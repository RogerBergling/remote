(() => {
  "use strict";

  const el = (id) => document.getElementById(id);
  const bootSection = el("boot-section");
  const bootstrapSection = el("bootstrap-section");
  const loginSection = el("login-section");
  const dashboardSection = el("dashboard-section");
  const bootstrapForm = el("bootstrap-form");
  const loginForm = el("login-form");
  const bootstrapError = el("bootstrap-error");
  const loginError = el("login-error");
  const loginPasskey = el("login-passkey");
  const passkeyNote = el("passkey-note");
  const changePasswordButton = el("change-password");
  const testEmailButton = el("test-email");
  const dashboardError = el("dashboard-error");
  const dashboardMessage = el("dashboard-message");
  const queueList = el("queue-list");
  const queueEmpty = el("queue-empty");
  const queueCount = el("queue-count");
  const queueTitle = el("queue-title");
  const tabOpen = el("tab-open");
  const tabHistory = el("tab-history");
  const detailsModal = el("details-modal");
  const detailsTitle = el("details-title");
  const detailsBody = el("details-body");
  const detailsClose = el("details-close");
  const adminIdentity = el("admin-identity");
  const adminBadge = el("admin-badge");
  const viewSection = el("view-section");
  const viewStage = el("view-stage");
  const fullscreenButton = el("fullscreen-view");
  const viewTitle = el("view-title");
  const viewStatus = el("view-status");
  const viewTicket = el("view-ticket");
  const adminVideo = el("admin-video");
  const adminCanvas = el("admin-canvas");
  const endViewButton = el("end-view");
  const viewError = el("view-error");
  const adminChat = el("admin-chat");
  const adminChatLog = el("admin-chat-log");
  const adminChatForm = el("admin-chat-form");
  const adminChatInput = el("admin-chat-input");
  const ticketChatSection = el("ticket-chat-section");
  const ticketChatTitle = el("ticket-chat-title");
  const ticketChatLog = el("ticket-chat-log");
  const ticketChatForm = el("ticket-chat-form");
  const ticketChatInput = el("ticket-chat-input");
  const ticketChatError = el("ticket-chat-error");
  const passwordModal = el("password-modal");
  const passwordModalForm = el("password-modal-form");
  const passwordModalTitle = el("password-modal-title");
  const passwordModalCurrent = el("password-modal-current");
  const passwordModalNewFields = el("password-modal-new-fields");
  const passwordModalNew = el("password-modal-new");
  const passwordModalConfirm = el("password-modal-confirm");
  const passwordModalError = el("password-modal-error");
  const passwordModalCancel = el("password-modal-cancel");

  let csrf = "";
  let pollTimer = null;
  let eventSource = null;
  let refreshing = false;
  let queueRefreshQueued = false;
  let viewState = null;
  let pendingCandidates = [];
  let chatState = null;
  let currentTab = "open";
  let hasPassword = false;
  let passkeyCount = 0;
  let stepUpFresh = false;
  let passwordModalResolve = null;
  let passwordModalReject = null;
  const passkeySupported = Boolean(window.PublicKeyCredential) && window.isSecureContext;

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

  function setMessage(node, message) {
    if (!message) {
      node.textContent = "";
      node.hidden = true;
      return;
    }
    node.textContent = message;
    node.hidden = false;
  }

  function b64urlToBuf(value) {
    const padded = value + "=".repeat((4 - (value.length % 4)) % 4);
    const base64 = padded.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function bufToB64url(value) {
    if (!value) return null;
    const bytes = new Uint8Array(value);
    let binary = "";
    for (const byte of bytes) {
      binary += String.fromCharCode(byte);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeCreationOptions(options) {
    const pk = options.publicKey;
    pk.challenge = b64urlToBuf(pk.challenge);
    pk.user.id = b64urlToBuf(pk.user.id);
    if (Array.isArray(pk.excludeCredentials)) {
      for (const credential of pk.excludeCredentials) {
        credential.id = b64urlToBuf(credential.id);
      }
    }
    return options;
  }

  function decodeRequestOptions(options) {
    const pk = options.publicKey;
    pk.challenge = b64urlToBuf(pk.challenge);
    if (Array.isArray(pk.allowCredentials)) {
      for (const credential of pk.allowCredentials) {
        credential.id = b64urlToBuf(credential.id);
      }
    }
    return options;
  }

  function credentialJSON(credential, isCreate) {
    const response = isCreate
      ? {
          clientDataJSON: bufToB64url(credential.response.clientDataJSON),
          attestationObject: bufToB64url(credential.response.attestationObject),
          transports: credential.response.getTransports
            ? credential.response.getTransports()
            : [],
        }
      : {
          clientDataJSON: bufToB64url(credential.response.clientDataJSON),
          authenticatorData: bufToB64url(credential.response.authenticatorData),
          signature: bufToB64url(credential.response.signature),
          userHandle: credential.response.userHandle
            ? bufToB64url(credential.response.userHandle)
            : null,
        };

    return {
      id: credential.id,
      rawId: bufToB64url(credential.rawId),
      type: credential.type,
      response,
      clientExtensionResults: credential.getClientExtensionResults
        ? credential.getClientExtensionResults()
        : {},
      authenticatorAttachment: credential.authenticatorAttachment || undefined,
    };
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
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

  function hideAll() {
    show(bootSection, false);
    show(bootstrapSection, false);
    show(loginSection, false);
    show(dashboardSection, false);
  }

  function stopEvents() {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
  }

  function startEvents() {
    if (eventSource) return;
    eventSource = new EventSource("/admin/api/events");
    // A reconnect may have missed events while the page was hidden or offline.
    eventSource.addEventListener("open", () => refreshQueue());
    eventSource.addEventListener("message", (event) => {
      let update;
      try {
        update = JSON.parse(event.data);
      } catch {
        return;
      }
      if (update.type === "message") {
        if (chatState && chatState.ticketId === update.ticket_id) {
          loadTicketChat();
        }
        return;
      }
      if (update.type === "queue") {
        refreshQueue();
      }
    });
  }

  function stopPolling() {
    stopEvents();
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function startPolling() {
    stopPolling();
    startEvents();
    pollTimer = setInterval(() => {
      if (!document.hidden) refreshQueue();
    }, 4000);
  }

  async function load() {
    hideAll();
    loginPasskey.hidden = !passkeySupported;
    passkeyNote.textContent = passkeySupported
      ? "Passkeys are optional. They require a browser and origin that support WebAuthn."
      : "This browser does not support passkeys. Use your password.";
    changePasswordButton.hidden = true;
    setError(bootstrapError, "");
    setError(loginError, "");
    setError(dashboardError, "");
    setMessage(dashboardMessage, "");

    let status;
    try {
      status = await api("/admin/api/bootstrap/status");
    } catch (error) {
      show(loginSection, true);
      setError(loginError, error.message);
      return;
    }

    if (status.needs_bootstrap) {
      const token = new URLSearchParams(window.location.search).get("token");
      if (token) {
        show(bootstrapSection, true);
      } else {
        show(bootSection, true);
      }
      return;
    }

    try {
      const session = await api("/admin/api/session");
      csrf = session.csrf;
      hasPassword = Boolean(session.has_password);
      passkeyCount = Number(session.passkey_count || 0);
      stepUpFresh = Boolean(session.step_up_fresh);
      adminIdentity.textContent = `${session.display_name} (@${session.username})`;
      adminBadge.textContent = stepUpFresh ? "Verified" : "Signed in";
      changePasswordButton.hidden = !hasPassword;
      testEmailButton.hidden = !session.email_enabled;
      el("add-passkey").hidden = !passkeySupported;
      loginPasskey.hidden = !passkeySupported;
      passkeyNote.textContent = passkeySupported
        ? "Passkeys are optional. They require a browser and origin that support WebAuthn."
        : "This browser does not support passkeys. Use your password.";
      show(dashboardSection, true);
      setTabState();
      await refreshQueue();
      startPolling();
    } catch (error) {
      csrf = "";
      show(loginSection, true);
      if (error.status !== 401) {
        setError(loginError, error.message);
      }
    }
  }

  function setTabState() {
    const history = currentTab === "history";
    tabOpen.className = history ? "button button-secondary" : "button";
    tabHistory.className = history ? "button" : "button button-secondary";
    tabOpen.setAttribute("aria-selected", String(!history));
    tabHistory.setAttribute("aria-selected", String(history));
    queueTitle.textContent = history ? "Ticket history" : "Open tickets";
  }

  async function refreshQueue() {
    if (refreshing) {
      queueRefreshQueued = true;
      return;
    }
    refreshing = true;
    const history = currentTab === "history";
    try {
      const data = await api(history ? "/admin/api/history" : "/admin/api/queue");
      const tickets = data.tickets || [];
      renderQueue(tickets, history);
      setError(dashboardError, "");
      if (!history) {
        if (chatState && !tickets.some((ticket) => ticket.id === chatState.ticketId)) {
          closeTicketChat();
        }
        if (viewState && viewState.ticket && !tickets.some((ticket) => ticket.id === viewState.ticket.id)) {
          cleanupView("Ticket is no longer open", "The view was ended.");
        }
      }
    } catch (error) {
      if (error.status === 401) {
        queueRefreshQueued = false;
        stopPolling();
        cleanupView(null, null);
        closeTicketChat();
        csrf = "";
        hideAll();
        show(loginSection, true);
        return;
      }
      setError(dashboardError, error.message);
    } finally {
      refreshing = false;
      if (queueRefreshQueued) {
        queueRefreshQueued = false;
        refreshQueue();
      }
    }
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

  function openTicketChat(ticket) {
    if (chatState && chatState.ticketId === ticket.id) {
      show(ticketChatSection, true);
      return;
    }
    closeTicketChat();
    chatState = {
      ticketId: ticket.id,
      ticket,
      after: 0,
      seen: new Set(),
      timer: null,
    };
    ticketChatTitle.textContent = `${ticket.reference} · ${ticket.display_name}`;
    ticketChatLog.replaceChildren();
    setError(ticketChatError, "");
    ticketChatInput.disabled = false;
    ticketChatForm.querySelector("button[type=submit]").disabled = false;
    show(ticketChatSection, true);
    loadTicketChat();
    chatState.timer = setInterval(loadTicketChat, 3000);
  }

  function closeTicketChat() {
    if (chatState && chatState.timer) {
      clearInterval(chatState.timer);
    }
    chatState = null;
    show(ticketChatSection, false);
  }

  async function loadTicketChat() {
    const state = chatState;
    if (!state) return;
    try {
      const data = await api(`/admin/api/tickets/${encodeURIComponent(state.ticketId)}/messages?after=${state.after}`);
      if (chatState !== state) return;
      for (const message of data.messages || []) {
        appendTicketMessage(message);
      }
      setError(ticketChatError, "");
    } catch (error) {
      if (chatState !== state) return;
      if (error.status === 401) {
        closeTicketChat();
        return;
      }
      setError(ticketChatError, error.message);
    }
  }

  function appendTicketMessage(message) {
    if (!chatState || !message || !message.id || chatState.seen.has(message.id)) return;
    chatState.seen.add(message.id);
    const when = Date.parse(message.created_at);
    if (!Number.isNaN(when)) {
      const seconds = Math.floor(when / 1000);
      if (seconds > chatState.after) chatState.after = seconds;
    }
    const label = message.sender === "admin" ? "You" : (chatState.ticket.display_name || "User");
    appendChat(ticketChatLog, label, message.body);
  }

  function wsURL(path) {
    const scheme = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${scheme}//${window.location.host}${path}`;
  }

  function sendViewSignal(message) {
    if (viewState && viewState.ws && viewState.ws.readyState === WebSocket.OPEN) {
      viewState.ws.send(JSON.stringify(message));
    }
  }

  function setViewStatus(text, warn) {
    viewStatus.textContent = text;
    viewStatus.className = warn ? "badge badge-warn" : "badge";
  }

  function flushViewCandidates() {
    if (!viewState || !viewState.pc || !viewState.pc.remoteDescription) return;
    for (const candidate of pendingCandidates.splice(0)) {
      viewState.pc.addIceCandidate(candidate).catch(() => {});
    }
  }

  function cleanupView(title, detail) {
    if (viewState) {
      if (viewState.pc) viewState.pc.close();
      if (viewState.ws) viewState.ws.close();
    }
    viewState = null;
    pendingCandidates = [];
    adminVideo.srcObject = null;
    show(adminVideo, false);
    show(adminCanvas, false);
    show(adminChat, false);
    show(fullscreenButton, false);
    endViewButton.hidden = true;
    if (document.fullscreenElement === viewStage) {
      document.exitFullscreen().catch(() => {});
    }
    if (title) {
      show(viewSection, true);
      viewTitle.textContent = title;
      viewTicket.textContent = detail || "";
      setViewStatus("ended", false);
    } else {
      show(viewSection, false);
    }
  }

  function setupAdminPeer(join, ticket) {
    const pc = new RTCPeerConnection({
      iceServers: join.ice_servers || [],
      iceTransportPolicy: join.force_relay ? "relay" : "all",
    });
    pc.addTransceiver("video", { direction: "recvonly" });

    pc.onicecandidate = (event) => {
      if (event.candidate) {
        sendViewSignal({ type: "ice", candidate: event.candidate.toJSON() });
      }
    };

    pc.ontrack = (event) => {
      const stream = event.streams && event.streams[0]
        ? event.streams[0]
        : new MediaStream([event.track]);
      adminVideo.srcObject = stream;
      show(adminVideo, true);
      show(fullscreenButton, true);
      setViewStatus("connected", false);
      viewTicket.textContent = `Ticket ${ticket.reference} · ${ticket.display_name}`;
    };

    pc.onconnectionstatechange = () => {
      if (!viewState || viewState.pc !== pc) return;
      if (pc.connectionState === "failed") {
        setError(viewError, "The screen connection failed. Ask the user to share again.");
        setViewStatus("failed", true);
      } else if (pc.connectionState === "disconnected") {
        setViewStatus("disconnected", true);
      }
    };

    viewState.pc = pc;
  }

  async function drawRelayFrame(buffer) {
    const state = viewState;
    if (!state || state.mode !== "relay" || state.relayBusy) return;
    state.relayBusy = true;
    try {
      const blob = new Blob([buffer], { type: "image/jpeg" });
      const bitmap = await createImageBitmap(blob);
      if (viewState !== state) {
        bitmap.close();
        return;
      }
      if (adminCanvas.width !== bitmap.width || adminCanvas.height !== bitmap.height) {
        adminCanvas.width = bitmap.width;
        adminCanvas.height = bitmap.height;
      }
      const context = adminCanvas.getContext("2d");
      context.drawImage(bitmap, 0, 0);
      bitmap.close();
      show(adminCanvas, true);
      show(adminVideo, false);
      show(fullscreenButton, true);
      setViewStatus("connected", false);
    } catch {
      // Drop a corrupt frame; the next one will arrive shortly.
    } finally {
      state.relayBusy = false;
    }
  }

  function openAdminWS(sessionId) {
    const ws = new WebSocket(wsURL("/admin/api/ws"));
    ws.binaryType = "arraybuffer";
    viewState.ws = ws;

    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ type: "join", session_id: sessionId }));
    });

    ws.addEventListener("message", async (event) => {
      if (viewState && viewState.mode === "relay" && event.data instanceof ArrayBuffer) {
        await drawRelayFrame(event.data);
        return;
      }
      let message;
      try {
        message = JSON.parse(event.data);
      } catch {
        return;
      }
      if (!viewState) return;

      if (message.type === "peer_ready") {
        if (viewState.mode === "relay") {
          setViewStatus("connected", false);
          viewTitle.textContent = "User connected";
          viewTicket.textContent = `Ticket ${viewState.ticket.reference} · ${viewState.ticket.display_name}`;
          show(adminChat, true);
          return;
        }
        if (viewState.hasOffer) return;
        try {
          const offer = await viewState.pc.createOffer();
          await viewState.pc.setLocalDescription(offer);
          viewState.hasOffer = true;
          sendViewSignal({ type: "offer", sdp: viewState.pc.localDescription });
          setViewStatus("connecting", true);
          viewTitle.textContent = "User connected";
          show(adminChat, true);
        } catch (error) {
          setError(viewError, error.message || "Could not create the screen offer.");
        }
        return;
      }

      if (message.type === "answer") {
        try {
          await viewState.pc.setRemoteDescription(message.sdp);
          flushViewCandidates();
        } catch (error) {
          setError(viewError, error.message || "Could not accept the screen answer.");
        }
        return;
      }

      if (message.type === "ice") {
        if (!message.candidate) return;
        if (viewState.pc && viewState.pc.remoteDescription) {
          viewState.pc.addIceCandidate(message.candidate).catch(() => {});
        } else {
          pendingCandidates.push(message.candidate);
        }
        return;
      }

      if (message.type === "chat") {
        appendChat(adminChatLog, message.from === "user" ? "User" : "Admin", message.text);
        return;
      }

      if (message.type === "state") {
        setViewStatus(message.status || "active", message.status !== "active");
        return;
      }

      if (message.type === "ended") {
        const reason = message.reason === "user_stopped" ? "The user stopped sharing." : "The screen view ended.";
        cleanupView("Screen view ended", reason);
        return;
      }

      if (message.type === "error") {
        setError(viewError, message.message || "Signaling error.");
      }
    });

    ws.addEventListener("close", () => {
      if (!viewState) return;
      cleanupView("Screen view ended", "The user or the server closed the connection.");
    });
  }

  function openPasswordModal({ title, newPassword }) {
    if (passwordModalResolve) {
      passwordModalReject?.(new Error("Verification cancelled."));
    }
    return new Promise((resolve, reject) => {
      passwordModalResolve = resolve;
      passwordModalReject = reject;
      passwordModalTitle.textContent = title;
      passwordModalCurrent.value = "";
      passwordModalNew.value = "";
      passwordModalConfirm.value = "";
      setError(passwordModalError, "");
      show(passwordModalNewFields, Boolean(newPassword));
      show(passwordModal, true);
      passwordModalCurrent.focus();
    });
  }

  function closePasswordModal(error) {
    show(passwordModal, false);
    const reject = passwordModalReject;
    passwordModalResolve = null;
    passwordModalReject = null;
    if (error && reject) reject(error);
  }

  passwordModalForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const current = passwordModalCurrent.value;
    if (!current) {
      setError(passwordModalError, "Enter your current password.");
      return;
    }
    if (!passwordModalNewFields.hidden) {
      const next = passwordModalNew.value;
      const confirm = passwordModalConfirm.value;
      if (next.length < 12) {
        setError(passwordModalError, "Use at least 12 characters.");
        return;
      }
      if (next !== confirm) {
        setError(passwordModalError, "The new passwords do not match.");
        return;
      }
      const resolve = passwordModalResolve;
      closePasswordModal(null);
      resolve({ current, next });
      return;
    }
    const resolve = passwordModalResolve;
    closePasswordModal(null);
    resolve(current);
  });

  passwordModalCancel.addEventListener("click", () => {
    closePasswordModal(new Error("Verification was cancelled."));
  });

  async function performStepUp() {
    if (hasPassword) {
      const password = await openPasswordModal({
        title: "Confirm your admin password",
        newPassword: false,
      });
      await api("/admin/api/stepup/password", {
        method: "POST",
        body: JSON.stringify({ password }),
      });
      stepUpFresh = true;
      adminBadge.textContent = "Verified";
      return;
    }

    if (!passkeySupported) {
      throw new Error("No password or supported passkey is available.");
    }
    const stepOptions = await api("/admin/api/stepup/begin", {
      method: "POST",
      body: "{}",
    });
    const assertion = await navigator.credentials.get(decodeRequestOptions(stepOptions));
    if (!assertion) throw new Error("Verification was cancelled.");
    await api("/admin/api/stepup/finish", {
      method: "POST",
      body: JSON.stringify(credentialJSON(assertion, false)),
    });
    stepUpFresh = true;
    adminBadge.textContent = "Verified";
  }

  async function startView(ticket, mode = "webrtc") {
    if (viewState) {
      setError(dashboardError, "End the current screen view before starting another.");
      return;
    }
    setError(viewError, "");
    setError(dashboardError, "");
    show(viewSection, true);
    viewTitle.textContent = `Starting ${mode === "relay" ? "relay " : ""}view for ${ticket.reference}`;
    viewTicket.textContent = `Ticket ${ticket.reference} · ${ticket.display_name}`;
    setViewStatus("starting", true);
    endViewButton.hidden = false;
    show(adminVideo, false);
    show(adminCanvas, false);
    show(adminChat, false);
    show(fullscreenButton, false);

    const attempt = async () => api(`/admin/api/tickets/${encodeURIComponent(ticket.id)}/view`, {
      method: "POST",
      body: JSON.stringify({ mode }),
    });

    try {
      let join;
      try {
        join = await attempt();
      } catch (error) {
        if (error.status === 403 && error.data && error.data.error === "step_up_required") {
          setViewStatus("verifying", true);
          viewTitle.textContent = "Verify your admin login";
          viewTicket.textContent = "A fresh password or passkey step-up is required before starting a screen view.";
          await performStepUp();
          join = await attempt();
        } else {
          throw error;
        }
      }

      const selectedMode = join.mode || mode;
      viewState = {
        sessionId: join.session_id,
        ticket,
        mode: selectedMode,
        pc: null,
        ws: null,
        hasOffer: false,
        relayBusy: false,
      };
      if (selectedMode === "webrtc") {
        setupAdminPeer(join, ticket);
      }
      openAdminWS(join.session_id);
      setViewStatus("waiting", true);
      viewTitle.textContent = selectedMode === "relay" ? "Waiting for the user (relay)" : "Waiting for the user";
      viewTicket.textContent = `Ticket ${ticket.reference} · ${ticket.display_name}${selectedMode === "relay" ? " · 443 relay" : ""}`;
    } catch (error) {
      cleanupView("Could not start the view", error.message);
      setError(viewError, error.message);
    }
  }

  function endView() {
    sendViewSignal({ type: "end", reason: "admin_ended" });
    cleanupView("Screen view ended", "The user was notified.");
  }

  function renderQueue(tickets, history) {
    queueList.replaceChildren();
    queueCount.textContent = String(tickets.length);
    queueEmpty.textContent = history
      ? "No closed, expired, spam, or deleted tickets yet."
      : "No open tickets right now.";
    show(queueEmpty, tickets.length === 0);

    for (const ticket of tickets) {
      const card = document.createElement("article");
      card.className = "ticket";

      const head = document.createElement("div");
      head.className = "ticket-head";

      const reference = document.createElement("span");
      reference.className = "ticket-ref";
      reference.textContent = ticket.reference;

      const badge = document.createElement("span");
      badge.className = ticket.status === "waiting" ? "badge badge-warn" : "badge";
      badge.textContent = ticket.status;

      head.append(reference, badge);

      const title = document.createElement("h3");
      title.textContent = ticket.display_name;

      const issue = document.createElement("p");
      issue.className = "ticket-issue";
      issue.textContent = ticket.issue;

      const meta = document.createElement("p");
      meta.className = "meta";
      const closed = ticket.closed_at ? ` · Closed ${formatDate(ticket.closed_at)}` : "";
      const ip = ticket.client_ip ? ` · IP ${ticket.client_ip}` : "";
      meta.textContent = history
        ? `Created ${formatDate(ticket.created_at)}${closed}${ip}`
        : `Created ${formatDate(ticket.created_at)} · Expires ${formatDate(ticket.expires_at)}${ip}`;

      const actions = document.createElement("div");
      actions.className = "button-row";

      const details = document.createElement("button");
      details.type = "button";
      details.className = "button button-secondary";
      details.textContent = "Details";
      details.addEventListener("click", () => showTicketDetails(ticket));
      actions.append(details);

      if (!history) {
        if (ticket.status === "waiting" || ticket.status === "claimed") {
          const chat = document.createElement("button");
          chat.type = "button";
          chat.className = "button button-secondary";
          chat.textContent = "Chat";
          chat.addEventListener("click", () => openTicketChat(ticket));
          actions.append(chat);

          const spam = document.createElement("button");
          spam.type = "button";
          spam.className = "button button-secondary";
          spam.textContent = "Spam";
          spam.addEventListener("click", () => markSpam(ticket.id, spam));
          actions.append(spam);

          const remove = document.createElement("button");
          remove.type = "button";
          remove.className = "button button-secondary";
          remove.textContent = "Delete";
          remove.addEventListener("click", () => deleteTicket(ticket.id, remove));
          actions.append(remove);
        }

        if (ticket.status === "waiting") {
          const claim = document.createElement("button");
          claim.type = "button";
          claim.className = "button";
          claim.textContent = "Claim ticket";
          claim.addEventListener("click", () => claimTicket(ticket.id, claim));
          actions.append(claim);
        }

        if (ticket.status === "claimed") {
          const viewButton = document.createElement("button");
          viewButton.type = "button";
          viewButton.className = "button";
          viewButton.textContent = ticket.view_session ? "Open view" : "View screen";
          viewButton.addEventListener("click", () => startView(ticket, "webrtc"));
          actions.append(viewButton);

          const relayButton = document.createElement("button");
          relayButton.type = "button";
          relayButton.className = "button button-secondary";
          relayButton.textContent = "Relay view";
          relayButton.title = "View through the app over 443; no TURN required";
          relayButton.addEventListener("click", () => startView(ticket, "relay"));
          actions.append(relayButton);

          const close = document.createElement("button");
          close.type = "button";
          close.className = "button button-secondary";
          close.textContent = "Close ticket";
          close.addEventListener("click", () => closeTicket(ticket.id, close));
          actions.append(close);
        }
      }

      card.append(head, title, issue, meta, actions);
      queueList.append(card);
    }
  }

  function detailLabel(key) {
    return key.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
  }

  function detailValue(value) {
    if (value === null || value === undefined || value === "") return "—";
    if (Array.isArray(value)) return value.length ? value.join(", ") : "—";
    if (typeof value === "object") return JSON.stringify(value);
    if (typeof value === "boolean") return value ? "Yes" : "No";
    return String(value);
  }

  function addDetail(key, value) {
    const row = document.createElement("div");
    row.className = "detail-row";
    const label = document.createElement("span");
    label.className = "detail-key";
    label.textContent = detailLabel(key);
    const text = document.createElement("span");
    text.className = "detail-value";
    text.textContent = detailValue(value);
    row.append(label, text);
    detailsBody.append(row);
  }

  function showTicketDetails(ticket) {
    detailsTitle.textContent = `${ticket.reference} · ${ticket.display_name}`;
    detailsBody.replaceChildren();
    addDetail("Reference", ticket.reference);
    addDetail("Status", ticket.status);
    addDetail("Name", ticket.display_name);
    addDetail("Created", formatDate(ticket.created_at));
    addDetail("Expires", formatDate(ticket.expires_at));
    addDetail("Claimed", formatDate(ticket.claimed_at));
    addDetail("Closed", formatDate(ticket.closed_at));
    addDetail("Client IP", ticket.client_ip);
    addDetail("User agent", ticket.user_agent);
    const info = ticket.client_info || {};
    for (const key of Object.keys(info).sort()) {
      addDetail(key, info[key]);
    }
    addDetail("Issue", ticket.issue);
    show(detailsModal, true);
    detailsClose.focus();
  }

  function closeDetails() {
    show(detailsModal, false);
  }

  async function claimTicket(id, button) {
    button.disabled = true;
    setError(dashboardError, "");
    try {
      await api(`/admin/api/tickets/${encodeURIComponent(id)}/claim`, {
        method: "POST",
        body: "{}",
      });
      setMessage(dashboardMessage, "Ticket claimed.");
      await refreshQueue();
    } catch (error) {
      setError(dashboardError, error.message);
    } finally {
      button.disabled = false;
    }
  }

  async function closeTicket(id, button) {
    button.disabled = true;
    setError(dashboardError, "");
    try {
      await api(`/admin/api/tickets/${encodeURIComponent(id)}/close`, {
        method: "POST",
        body: "{}",
      });
      if (chatState && chatState.ticketId === id) closeTicketChat();
      if (viewState && viewState.ticket && viewState.ticket.id === id) {
        cleanupView("Ticket closed", "The view was ended.");
      }
      setMessage(dashboardMessage, "Ticket closed.");
      await refreshQueue();
    } catch (error) {
      setError(dashboardError, error.message);
    } finally {
      button.disabled = false;
    }
  }

  async function markSpam(id, button) {
    if (!window.confirm("Mark this ticket as spam and remove it from the queue?")) return;
    button.disabled = true;
    setError(dashboardError, "");
    try {
      await api(`/admin/api/tickets/${encodeURIComponent(id)}/spam`, {
        method: "POST",
        body: "{}",
      });
      if (viewState && viewState.ticket && viewState.ticket.id === id) {
        cleanupView("Ticket marked spam", "The view was ended.");
      }
      if (chatState && chatState.ticketId === id) closeTicketChat();
      setMessage(dashboardMessage, "Ticket marked as spam.");
      await refreshQueue();
    } catch (error) {
      setError(dashboardError, error.message);
    } finally {
      button.disabled = false;
    }
  }

  async function deleteTicket(id, button) {
    if (!window.confirm("Move this ticket to History and remove it from the public page?")) return;
    button.disabled = true;
    setError(dashboardError, "");
    try {
      await api(`/admin/api/tickets/${encodeURIComponent(id)}/delete`, {
        method: "POST",
        body: "{}",
      });
      if (viewState && viewState.ticket && viewState.ticket.id === id) {
        cleanupView("Ticket deleted", "The view was ended. The ticket is in History.");
      }
      if (chatState && chatState.ticketId === id) closeTicketChat();
      setMessage(dashboardMessage, "Ticket moved to History.");
      await refreshQueue();
    } catch (error) {
      setError(dashboardError, error.message);
    } finally {
      button.disabled = false;
    }
  }

  bootstrapForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setError(bootstrapError, "");
    const token = new URLSearchParams(window.location.search).get("token");
    const username = el("bootstrap-username").value.trim();
    const displayName = el("bootstrap-display-name").value.trim();
    const password = el("bootstrap-password").value;
    const passwordConfirm = el("bootstrap-password-confirm").value;
    if (!token) {
      setError(bootstrapError, "The bootstrap token is missing from the URL.");
      return;
    }
    if (!username) {
      setError(bootstrapError, "Enter a username.");
      return;
    }
    if (!displayName) {
      setError(bootstrapError, "Enter a display name.");
      return;
    }
    if (password.length < 12) {
      setError(bootstrapError, "Use a password of at least 12 characters.");
      return;
    }
    if (password !== passwordConfirm) {
      setError(bootstrapError, "The passwords do not match.");
      return;
    }
    const button = bootstrapForm.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      await api("/admin/api/bootstrap/password", {
        method: "POST",
        body: JSON.stringify({
          token,
          username,
          display_name: displayName,
          password,
        }),
      });
      window.history.replaceState({}, "", "/admin");
      await load();
    } catch (error) {
      setError(bootstrapError, error.message);
    } finally {
      button.disabled = false;
    }
  });

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setError(loginError, "");
    const username = el("login-username").value.trim();
    const password = el("login-password").value;
    if (!username) {
      setError(loginError, "Enter your username.");
      return;
    }
    if (!password) {
      setError(loginError, "Enter your password.");
      return;
    }
    const button = loginForm.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      await api("/admin/api/login/password", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      await load();
    } catch (error) {
      setError(loginError, error.message);
    } finally {
      button.disabled = false;
    }
  });

  loginPasskey.addEventListener("click", async () => {
    setError(loginError, "");
    const username = el("login-username").value.trim();
    if (!username) {
      setError(loginError, "Enter your username first.");
      return;
    }
    if (!passkeySupported) {
      setError(loginError, "This browser does not support passkeys.");
      return;
    }
    loginPasskey.disabled = true;
    try {
      const options = await api("/admin/api/login/begin", {
        method: "POST",
        body: JSON.stringify({ username }),
      });
      const credential = await navigator.credentials.get(decodeRequestOptions(options));
      if (!credential) throw new Error("Passkey verification was cancelled.");
      await api("/admin/api/login/finish", {
        method: "POST",
        body: JSON.stringify(credentialJSON(credential, false)),
      });
      await load();
    } catch (error) {
      setError(loginError, error.message);
    } finally {
      loginPasskey.disabled = false;
    }
  });

  changePasswordButton.addEventListener("click", async () => {
    setError(dashboardError, "");
    setMessage(dashboardMessage, "");
    let values;
    try {
      values = await openPasswordModal({
        title: "Change admin password",
        newPassword: true,
      });
    } catch {
      return;
    }
    try {
      await api("/admin/api/password", {
        method: "POST",
        body: JSON.stringify({ current_password: values.current, new_password: values.next }),
      });
      setMessage(dashboardMessage, "Password changed.");
    } catch (error) {
      setError(dashboardError, error.message);
    }
  });

  el("add-passkey").addEventListener("click", async (event) => {
    const button = event.currentTarget;
    if (!passkeySupported) {
      setError(dashboardError, "This browser does not support passkeys.");
      return;
    }
    button.disabled = true;
    setError(dashboardError, "");
    setMessage(dashboardMessage, "");
    try {
      await performStepUp();

      const createOptions = await api("/admin/api/passkeys/begin", {
        method: "POST",
        body: "{}",
      });
      const credential = await navigator.credentials.create(decodeCreationOptions(createOptions));
      if (!credential) throw new Error("Passkey creation was cancelled.");
      await api("/admin/api/passkeys/finish", {
        method: "POST",
        body: JSON.stringify(credentialJSON(credential, true)),
      });
      setMessage(dashboardMessage, "Passkey added.");
    } catch (error) {
      setError(dashboardError, error.message);
    } finally {
      button.disabled = false;
    }
  });

  ticketChatForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!chatState) return;
    const text = ticketChatInput.value.trim();
    if (!text) return;
    const button = ticketChatForm.querySelector("button[type=submit]");
    button.disabled = true;
    setError(ticketChatError, "");
    try {
      const message = await api(`/admin/api/tickets/${encodeURIComponent(chatState.ticketId)}/messages`, {
        method: "POST",
        body: JSON.stringify({ body: text }),
      });
      appendTicketMessage(message);
      ticketChatInput.value = "";
    } catch (error) {
      setError(ticketChatError, error.message);
    } finally {
      button.disabled = false;
    }
  });

  el("close-ticket-chat").addEventListener("click", closeTicketChat);

  adminChatForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const text = adminChatInput.value.trim();
    if (!text) return;
    if (!viewState || !viewState.ws || viewState.ws.readyState !== WebSocket.OPEN) {
      setError(viewError, "The user is not connected yet.");
      return;
    }
    viewState.ws.send(JSON.stringify({ type: "chat", text }));
    appendChat(adminChatLog, "You", text);
    adminChatInput.value = "";
  });

  endViewButton.addEventListener("click", endView);

  function updateFullscreenLabel() {
    fullscreenButton.textContent = document.fullscreenElement === viewStage ? "Exit fullscreen" : "Fullscreen";
  }

  fullscreenButton.addEventListener("click", async () => {
    try {
      if (document.fullscreenElement) {
        await document.exitFullscreen();
      } else if (viewStage.requestFullscreen) {
        await viewStage.requestFullscreen();
      } else {
        setError(viewError, "This browser does not support fullscreen.");
      }
    } catch (error) {
      setError(viewError, error.message || "Could not enter fullscreen.");
    }
    updateFullscreenLabel();
  });
  document.addEventListener("fullscreenchange", updateFullscreenLabel);

  tabOpen.addEventListener("click", () => {
    if (currentTab === "open") return;
    currentTab = "open";
    setTabState();
    refreshQueue();
  });

  tabHistory.addEventListener("click", () => {
    if (currentTab === "history") return;
    currentTab = "history";
    setTabState();
    refreshQueue();
  });

  detailsClose.addEventListener("click", closeDetails);
  detailsModal.addEventListener("click", (event) => {
    if (event.target === detailsModal) closeDetails();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !detailsModal.hidden) closeDetails();
  });

  function refreshWhenVisible() {
    if (!document.hidden && !dashboardSection.hidden) {
      refreshQueue();
      if (chatState) loadTicketChat();
    }
  }

  document.addEventListener("visibilitychange", refreshWhenVisible);
  window.addEventListener("focus", refreshWhenVisible);

  window.addEventListener("beforeunload", () => {
    stopEvents();
    if (viewState) {
      sendViewSignal({ type: "end", reason: "admin_left" });
    }
  });

  testEmailButton.addEventListener("click", async () => {
    testEmailButton.disabled = true;
    setError(dashboardError, "");
    setMessage(dashboardMessage, "");
    try {
      await api("/admin/api/email/test", { method: "POST", body: "{}" });
      setMessage(dashboardMessage, "Test email sent. Check the SMTP_TO mailbox.");
    } catch (error) {
      const detail = error.data && error.data.detail;
      setError(dashboardError, detail ? `${error.message} ${detail}` : error.message);
    } finally {
      testEmailButton.disabled = false;
    }
  });

  el("logout").addEventListener("click", async () => {
    cleanupView(null, null);
    closeTicketChat();
    setError(dashboardError, "");
    try {
      await api("/admin/api/logout", { method: "POST", body: "{}" });
    } catch {
      // The cookie may already be gone; show the login form anyway.
    }
    stopPolling();
    csrf = "";
    await load();
  });

  load();
})();
