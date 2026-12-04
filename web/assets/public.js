(() => {
  "use strict";

  const el = (id) => document.getElementById(id);
  const form = el("ticket-form");
  const requestSection = el("request-section");
  const statusSection = el("status-section");
  const formError = el("form-error");
  const statusError = el("status-error");
  const ticketRef = el("ticket-ref");
  const statusTitle = el("status-title");
  const statusDetail = el("status-detail");
  const statusMeta = el("status-meta");
  const closeButton = el("close-ticket");
  const newTicketButton = el("new-ticket");

  const viewSection = el("view-section");
  const viewTitle = el("view-title");
  const viewDetail = el("view-detail");
  const viewError = el("view-error");
  const shareButton = el("share-screen");
  const stopButton = el("stop-share");
  const selfPreview = el("self-preview");
  const relayCanvas = el("relay-canvas");
  const userChat = el("user-chat");
  const userChatLog = el("user-chat-log");
  const userChatForm = el("user-chat-form");
  const userChatInput = el("user-chat-input");

  const demoBanner = el("demo-banner");
  const supportName = el("support-name");
  const chatSection = el("chat-section");
  const chatLog = el("chat-log");
  const chatForm = el("chat-form");
  const chatInput = el("chat-input");
  const chatError = el("chat-error");

  let timer = null;
  let pc = null;
  let ws = null;
  let localStream = null;
  let currentView = null;
  let sharing = false;
  let pendingCandidates = [];
  let relayTimer = null;
  let relayBusy = false;
  let relayToken = 0;
  let chatAfter = 0;
  let chatTimer = null;
  let currentTicketRef = "";
  let eventSource = null;
  let refreshing = false;
  let refreshQueued = false;
  const seenMessages = new Set();

  function isPrivateAddress(address) {
    if (!address) return false;
    if (address.includes(":")) {
      const lower = address.toLowerCase();
      return lower.startsWith("fc") || lower.startsWith("fd") ||
        lower.startsWith("fe80") || lower.startsWith("::1");
    }
    const parts = address.split(".").map(Number);
    if (parts.length !== 4 || parts.some((part) => Number.isNaN(part))) return false;
    return parts[0] === 10 ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168) ||
      (parts[0] === 169 && parts[1] === 254) ||
      (parts[0] === 127) ||
      (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127);
  }

  function collectLocalIPs() {
    return new Promise((resolve) => {
      if (!window.RTCPeerConnection) {
        resolve([]);
        return;
      }
      let pc = null;
      let finished = false;
      const addresses = new Set();
      const timer = setTimeout(finish, 1500);

      function finish() {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        if (pc) {
          try {
            pc.close();
          } catch {
            // Ignore close errors.
          }
        }
        resolve([...addresses]);
      }

      try {
        pc = new RTCPeerConnection({ iceServers: [] });
        pc.createDataChannel("probe");
        pc.onicecandidate = (event) => {
          if (!event.candidate) {
            finish();
            return;
          }
          let address = event.candidate.address || "";
          if (!address) {
            const parts = event.candidate.candidate.trim().split(/\s+/);
            address = parts[4] || "";
          }
          if (isPrivateAddress(address)) addresses.add(address);
        };
        pc.createOffer()
          .then((offer) => pc.setLocalDescription(offer))
          .catch(finish);
      } catch {
        finish();
      }
    });
  }

  async function collectClientInfo() {
    const info = {};
    try {
      info.user_agent = navigator.userAgent;
      info.platform = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "";
      info.language = navigator.language || "";
      info.languages = (navigator.languages || []).join(", ");
      info.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
      info.screen = `${screen.width}x${screen.height}`;
      info.available_screen = `${screen.availWidth}x${screen.availHeight}`;
      info.viewport = `${window.innerWidth}x${window.innerHeight}`;
      info.pixel_ratio = window.devicePixelRatio;
      info.color_depth = screen.colorDepth;
      info.orientation = screen.orientation ? screen.orientation.type : "";
      info.hardware_concurrency = navigator.hardwareConcurrency || 0;
      info.device_memory_gb = navigator.deviceMemory || 0;
      info.max_touch_points = navigator.maxTouchPoints || 0;
      info.cookie_enabled = navigator.cookieEnabled;
      info.online = navigator.onLine;
      info.webdriver = navigator.webdriver;
      info.do_not_track = navigator.doNotTrack || window.doNotTrack || "";
      info.pdf_viewer = navigator.pdfViewerEnabled;
      info.reduced_motion = window.matchMedia
        ? window.matchMedia("(prefers-reduced-motion: reduce)").matches
        : false;
      if (navigator.userAgentData && navigator.userAgentData.brands) {
        info.ua_brands = navigator.userAgentData.brands.map((brand) => `${brand.brand} ${brand.version}`).join(", ");
        info.ua_mobile = navigator.userAgentData.mobile;
      }
      const connection = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      if (connection) {
        info.connection_type = connection.effectiveType || "";
        info.connection_downlink = connection.downlink || 0;
        info.connection_rtt = connection.rtt || 0;
        info.connection_save_data = connection.saveData;
      }
      try {
        const canvas = document.createElement("canvas");
        const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
        if (gl) {
          const debug = gl.getExtension("WEBGL_debug_renderer_info");
          info.webgl_vendor = debug ? gl.getParameter(debug.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
          info.webgl_renderer = debug ? gl.getParameter(debug.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
        }
      } catch {
        // WebGL details are optional.
      }
      const privateIPs = await collectLocalIPs();
      info.private_ips = privateIPs;
      info.private_ip_note = privateIPs.length
        ? ""
        : "Not exposed by this browser (mDNS or privacy settings).";
    } catch {
      // Return whatever was collected before an unsupported API failed.
    }
    return info;
  }

  const clientInfoPromise = collectClientInfo();

  function show(node, visible) {
    node.hidden = !visible;
  }

  function setError(node, message) {
    if (!message) {
      node.textContent = "";
      node.hidden = true;
      return;
    }
    node.textContent = message;
    node.hidden = false;
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const response = await fetch(path, {
      credentials: "same-origin",
      ...options,
      headers,
    });

    let data = null;
    const text = await response.text();
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    if (!response.ok) {
      const error = new Error((data && data.message) || `Request failed (${response.status})`);
      error.status = response.status;
      error.data = data;
      throw error;
    }
    return data;
  }

  function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    return date.toLocaleString();
  }

  function appendChat(log, from, text) {
    const line = document.createElement("p");
    line.className = "chat-line";
    const who = document.createElement("strong");
    who.textContent = `${from}: `;
    line.append(who, document.createTextNode(text));
    log.append(line);
    log.scrollTop = log.scrollHeight;
  }

  async function loadMeta() {
    try {
      const meta = await api("/api/meta");
      if (meta.demo) show(demoBanner, true);
      if (meta.support_name) supportName.textContent = meta.support_name;
    } catch {
      // Meta is optional; the page still works without it.
    }
  }

  function startEvents() {
    if (eventSource) return;
    eventSource = new EventSource("/api/tickets/events");
    // A reconnect may have missed events while the page was hidden or offline.
    eventSource.addEventListener("open", () => refresh());
    eventSource.addEventListener("message", (event) => {
      let update;
      try {
        update = JSON.parse(event.data);
      } catch {
        return;
      }
      if (update.type === "message") {
        loadMessages();
        return;
      }
      if (update.type === "ticket") {
        refresh();
      }
    });
  }

  function stopEvents() {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
  }

  function startChatPolling() {
    if (chatTimer) return;
    loadMessages();
    chatTimer = setInterval(loadMessages, 3000);
  }

  function stopChatPolling() {
    if (chatTimer) {
      clearInterval(chatTimer);
      chatTimer = null;
    }
  }

  async function loadMessages() {
    try {
      const data = await api(`/api/tickets/messages?after=${chatAfter}`);
      for (const message of data.messages || []) {
        appendMessage(message);
      }
    } catch (error) {
      if (error.status === 404) {
        stopChatPolling();
        show(chatSection, false);
        return;
      }
      setError(chatError, error.message);
    }
  }

  function appendMessage(message) {
    if (!message || !message.id || seenMessages.has(message.id)) return;
    seenMessages.add(message.id);
    const when = Date.parse(message.created_at);
    if (!Number.isNaN(when)) {
      const seconds = Math.floor(when / 1000);
      if (seconds > chatAfter) chatAfter = seconds;
    }
    appendChat(chatLog, message.sender === "admin" ? supportName.textContent : "You", message.body);
  }

  function renderChat(ticket) {
    show(chatSection, true);
    const canSend = ticket.status === "waiting" || ticket.status === "claimed";
    chatInput.disabled = !canSend;
    chatForm.querySelector("button[type=submit]").disabled = !canSend;
    if (canSend) {
      startChatPolling();
    } else {
      stopChatPolling();
      loadMessages();
    }
  }

  function renderTicket(ticket) {
    ticketRef.textContent = ticket.reference;
    closeButton.hidden = ticket.status !== "waiting" && ticket.status !== "claimed";
    newTicketButton.hidden = !["closed", "expired", "spam"].includes(ticket.status);

    switch (ticket.status) {
      case "waiting":
        statusTitle.textContent = "Waiting for the admin";
        statusDetail.textContent = "Your ticket is in the queue. Keep this tab open. Nothing is shared until you explicitly allow it.";
        break;
      case "claimed":
        statusTitle.textContent = "The admin has claimed your ticket";
        statusDetail.textContent = "The admin can see your request. The next step is a consent prompt before any screen session starts.";
        break;
      case "closed":
        statusTitle.textContent = "Ticket closed";
        statusDetail.textContent = "This support request is closed. You can create a new one if you still need help.";
        break;
      case "spam":
        statusTitle.textContent = "Ticket closed";
        statusDetail.textContent = "This support request is no longer available.";
        break;
      case "expired":
        statusTitle.textContent = "Ticket expired";
        statusDetail.textContent = "No one claimed this request in time. Create a new ticket if you still need help.";
        break;
      default:
        statusTitle.textContent = "Ticket status";
        statusDetail.textContent = ticket.status;
    }

    statusMeta.textContent = `Created ${formatDate(ticket.created_at)} · Expires ${formatDate(ticket.expires_at)}`;
    if (currentTicketRef !== ticket.reference) {
      currentTicketRef = ticket.reference;
      chatAfter = 0;
      seenMessages.clear();
      chatLog.replaceChildren();
    }
    show(requestSection, false);
    show(statusSection, true);
    renderView(ticket);
    renderChat(ticket);
    schedulePoll(ticket);
    if (ticket.status === "waiting" || ticket.status === "claimed") {
      startEvents();
    } else {
      stopEvents();
    }
  }

  function renderView(ticket) {
    const view = ticket.view_session;
    if (!view || (view.status !== "pending" && view.status !== "active")) {
      currentView = null;
      if (sharing) {
        stopSharing(false);
      }
      show(viewSection, false);
      return;
    }

    const relay = view.mode === "relay";
    currentView = view;
    show(viewSection, true);
    setError(viewError, "");

    if (sharing) {
      viewTitle.textContent = relay ? "Sharing your screen (relay)" : "Sharing your screen";
      viewDetail.textContent = relay
        ? "Your screen is sent through this support site over HTTPS. The admin can see the selected screen. You can stop at any time."
        : "The admin can see the screen, window, or tab you selected. You can stop at any time.";
      show(shareButton, false);
      show(stopButton, true);
      return;
    }

    if (!window.isSecureContext) {
      viewTitle.textContent = "Screen sharing needs HTTPS or localhost";
      viewDetail.textContent = "This page is not a secure browser context, so the browser blocks screen capture. Open it through HTTPS, through an SSH tunnel to http://localhost:PORT, or use a dedicated test browser that treats this origin as secure.";
      shareButton.disabled = true;
      show(shareButton, true);
      show(stopButton, false);
      show(selfPreview, false);
      show(userChat, false);
      return;
    }

    if (view.status === "pending") {
      viewTitle.textContent = "The admin wants to view your screen";
      viewDetail.textContent = "Click Share screen. The browser will ask which screen, window, or tab to share. Nothing is shared until you choose.";
    } else {
      viewTitle.textContent = "The admin is waiting for your screen";
      viewDetail.textContent = "The session is active. Click Share screen to resume sharing.";
    }
    show(shareButton, true);
    shareButton.disabled = false;
    show(stopButton, false);
    show(selfPreview, false);
    show(userChat, false);
  }

  function schedulePoll(ticket) {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
    if (ticket.status !== "waiting" && ticket.status !== "claimed") {
      return;
    }
    timer = setInterval(refresh, 3000);
  }

  async function refresh() {
    if (refreshing) {
      refreshQueued = true;
      return;
    }
    refreshing = true;
    try {
      const ticket = await api("/api/tickets/me");
      setError(statusError, "");
      renderTicket(ticket);
    } catch (error) {
      if (error.status === 404) {
        refreshQueued = false;
        if (timer) clearInterval(timer);
        timer = null;
        stopEvents();
        stopChatPolling();
        stopSharing(false);
        show(chatSection, false);
        show(statusSection, false);
        show(requestSection, true);
        return;
      }
      setError(statusError, error.message);
    } finally {
      refreshing = false;
      if (refreshQueued) {
        refreshQueued = false;
        refresh();
      }
    }
  }

  function wsURL(path) {
    const scheme = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${scheme}//${window.location.host}${path}`;
  }

  function sendWS(message) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(message));
    }
  }

  function flushCandidates() {
    if (!pc || !pc.remoteDescription) return;
    for (const candidate of pendingCandidates.splice(0)) {
      pc.addIceCandidate(candidate).catch(() => {});
    }
  }

  function setupPeer(join) {
    const config = {
      iceServers: join.ice_servers || [],
      iceTransportPolicy: join.force_relay ? "relay" : "all",
    };
    pc = new RTCPeerConnection(config);

    for (const track of localStream.getTracks()) {
      pc.addTrack(track, localStream);
    }

    pc.onicecandidate = (event) => {
      if (event.candidate) {
        sendWS({ type: "ice", candidate: event.candidate.toJSON() });
      }
    };

    pc.onconnectionstatechange = () => {
      if (!pc) return;
      if (pc.connectionState === "failed") {
        setError(viewError, "The screen connection failed. Check the network and try again.");
      } else if (pc.connectionState === "connected") {
        viewDetail.textContent = "Connected. The admin can see the selected screen. You can stop at any time.";
      }
    };
  }

  function startRelayPump() {
    stopRelayPump();
    const token = relayToken;

    const tick = () => {
      if (token !== relayToken || !sharing || !ws || ws.readyState !== WebSocket.OPEN) return;
      if (relayBusy || ws.bufferedAmount > 4 << 20) return;
      const width = selfPreview.videoWidth;
      const height = selfPreview.videoHeight;
      if (!width || !height) return;

      const maxWidth = 1280;
      const scale = Math.min(1, maxWidth / width);
      const frameWidth = Math.max(1, Math.round(width * scale));
      const frameHeight = Math.max(1, Math.round(height * scale));
      if (relayCanvas.width !== frameWidth || relayCanvas.height !== frameHeight) {
        relayCanvas.width = frameWidth;
        relayCanvas.height = frameHeight;
      }

      const context = relayCanvas.getContext("2d");
      try {
        context.drawImage(selfPreview, 0, 0, frameWidth, frameHeight);
      } catch {
        return;
      }

      relayBusy = true;
      relayCanvas.toBlob((blob) => {
        relayBusy = false;
        if (!blob || token !== relayToken || !sharing || !ws || ws.readyState !== WebSocket.OPEN) {
          return;
        }
        blob.arrayBuffer().then((buffer) => {
          if (buffer.byteLength > 2 << 20) return;
          if (token === relayToken && sharing && ws && ws.readyState === WebSocket.OPEN) {
            ws.send(buffer);
          }
        }).catch(() => {});
      }, "image/jpeg", 0.7);
    };

    relayTimer = setInterval(tick, 125);
  }

  function stopRelayPump() {
    relayToken += 1;
    if (relayTimer) {
      clearInterval(relayTimer);
      relayTimer = null;
    }
    relayBusy = false;
  }

  function openWS(sessionId) {
    ws = new WebSocket(wsURL("/api/ws"));

    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ type: "join", session_id: sessionId }));
      show(userChat, true);
    });

    ws.addEventListener("message", async (event) => {
      let message;
      try {
        message = JSON.parse(event.data);
      } catch {
        return;
      }

      if (message.type === "offer") {
        if (!pc) return;
        try {
          await pc.setRemoteDescription(message.sdp);
          flushCandidates();
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          sendWS({ type: "answer", sdp: pc.localDescription });
        } catch (error) {
          setError(viewError, error.message || "Could not answer the screen request.");
        }
        return;
      }

      if (message.type === "ice") {
        if (!message.candidate) return;
        if (pc && pc.remoteDescription) {
          pc.addIceCandidate(message.candidate).catch(() => {});
        } else {
          pendingCandidates.push(message.candidate);
        }
        return;
      }

      if (message.type === "chat") {
        appendChat(userChatLog, message.from === "admin" ? supportName.textContent : "You", message.text);
        return;
      }

      if (message.type === "peer_ready") {
        viewDetail.textContent = "Connected to the admin. Waiting for the screen request.";
        return;
      }

      if (message.type === "ended") {
        const reason = message.reason === "admin_ended" ? "The admin ended the screen view." : "The screen view ended.";
        currentView = null;
        stopSharing(false);
        viewTitle.textContent = "Screen view ended";
        viewDetail.textContent = reason;
        show(shareButton, false);
        show(stopButton, false);
        return;
      }

      if (message.type === "error") {
        setError(viewError, message.message || "Signaling error.");
      }
    });

    ws.addEventListener("close", () => {
      if (sharing) {
        stopSharing(false);
        setError(viewError, "The screen connection closed. Click Share screen to try again.");
      }
    });
  }

  async function startSharing() {
    setError(viewError, "");
    if (!window.isSecureContext) {
      setError(viewError, "Screen sharing requires HTTPS or localhost. This page is not a secure context; open it through HTTPS or an SSH tunnel to http://localhost:PORT.");
      return;
    }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getDisplayMedia) {
      setError(viewError, "This browser does not expose screen capture. Try a current Chrome, Edge, Firefox, or Safari on a desktop; mobile browsers are usually unsupported.");
      return;
    }

    shareButton.disabled = true;
    try {
      localStream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
      if (localStream.getVideoTracks().length === 0) {
        throw new Error("No screen was selected.");
      }

      const join = await api("/api/tickets/view/join", { method: "POST", body: "{}" });
      if (!join.session_id) {
        throw new Error("No active screen view.");
      }

      const mode = join.mode === "relay" ? "relay" : "webrtc";
      currentView = { id: join.session_id, status: "active", mode };
      if (mode === "relay") {
        if (typeof relayCanvas.toBlob !== "function") {
          throw new Error("This browser cannot encode screen frames for the relay.");
        }
      } else {
        setupPeer(join);
      }
      openWS(join.session_id);

      selfPreview.srcObject = localStream;
      show(selfPreview, true);
      selfPreview.play().catch(() => {});
      show(shareButton, false);
      show(stopButton, true);
      sharing = true;
      if (mode === "relay") {
        startRelayPump();
        viewTitle.textContent = "Sharing your screen (relay)";
        viewDetail.textContent = "Your screen is sent through this support site over HTTPS. The admin can see the selected screen. You can stop at any time.";
      } else {
        viewTitle.textContent = "Sharing your screen";
        viewDetail.textContent = "The admin can see the screen, window, or tab you selected. You can stop at any time.";
      }

      const videoTrack = localStream.getVideoTracks()[0];
      videoTrack.addEventListener("ended", () => stopSharing(true));
    } catch (error) {
      if (localStream) {
        for (const track of localStream.getTracks()) track.stop();
        localStream = null;
      }
      setError(viewError, error.message || "Screen sharing was cancelled.");
      show(shareButton, true);
      show(stopButton, false);
    } finally {
      shareButton.disabled = false;
    }
  }

  function stopSharing(sendEnd) {
    if (sendEnd) {
      sendWS({ type: "end", reason: "user_stopped" });
    }
    stopRelayPump();
    if (localStream) {
      for (const track of localStream.getTracks()) track.stop();
      localStream = null;
    }
    if (pc) {
      pc.close();
      pc = null;
    }
    if (ws) {
      ws.close();
      ws = null;
    }
    pendingCandidates = [];
    sharing = false;
    selfPreview.srcObject = null;
    show(selfPreview, false);
    show(stopButton, false);
    show(userChat, false);
    if (currentView) {
      show(shareButton, true);
    }
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setError(formError, "");

    const displayName = el("display-name").value.trim();
    const issue = el("issue").value.trim();
    if (!displayName) {
      setError(formError, "Enter your name.");
      return;
    }
    if (!issue) {
      setError(formError, "Describe what you need help with.");
      return;
    }

    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      let clientInfo = {};
      try {
        clientInfo = await clientInfoPromise;
      } catch {
        clientInfo = {};
      }
      const ticket = await api("/api/tickets", {
        method: "POST",
        body: JSON.stringify({ display_name: displayName, issue, client_info: clientInfo }),
      });
      form.reset();
      renderTicket(ticket);
    } catch (error) {
      setError(formError, error.message);
    } finally {
      button.disabled = false;
    }
  });

  closeButton.addEventListener("click", async () => {
    setError(statusError, "");
    closeButton.disabled = true;
    try {
      await api("/api/tickets/close", { method: "POST", body: "{}" });
      await refresh();
    } catch (error) {
      setError(statusError, error.message);
    } finally {
      closeButton.disabled = false;
    }
  });

  newTicketButton.addEventListener("click", () => {
    stopEvents();
    stopChatPolling();
    stopSharing(false);
    if (timer) clearInterval(timer);
    timer = null;
    currentTicketRef = "";
    show(statusSection, false);
    show(chatSection, false);
    show(viewSection, false);
    show(requestSection, true);
    setError(formError, "");
  });

  shareButton.addEventListener("click", startSharing);
  stopButton.addEventListener("click", () => {
    stopSharing(true);
    viewTitle.textContent = "Screen sharing stopped";
    viewDetail.textContent = "You can share again while the admin is waiting.";
  });

  userChatForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const text = userChatInput.value.trim();
    if (!text || !ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify({ type: "chat", text }));
    appendChat(userChatLog, "You", text);
    userChatInput.value = "";
  });

  chatForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const text = chatInput.value.trim();
    if (!text) return;
    const button = chatForm.querySelector("button[type=submit]");
    button.disabled = true;
    setError(chatError, "");
    try {
      const message = await api("/api/tickets/messages", {
        method: "POST",
        body: JSON.stringify({ body: text }),
      });
      appendMessage(message);
      chatInput.value = "";
    } catch (error) {
      setError(chatError, error.message);
    } finally {
      button.disabled = false;
    }
  });

  function refreshWhenVisible() {
    if (!document.hidden) {
      refresh();
      if (!chatSection.hidden) loadMessages();
    }
  }

  document.addEventListener("visibilitychange", refreshWhenVisible);
  window.addEventListener("focus", refreshWhenVisible);

  window.addEventListener("beforeunload", () => {
    stopEvents();
    if (sharing) {
      sendWS({ type: "end", reason: "user_left" });
    }
    if (localStream) {
      for (const track of localStream.getTracks()) track.stop();
    }
  });

  loadMeta();
  refresh();
})();
