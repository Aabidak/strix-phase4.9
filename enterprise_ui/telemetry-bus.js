/* ============================================================================
   STRIX ENTERPRISE — CONSOLIDATED REAL-TIME TELEMETRY BUS (SINGLE SSE STREAM)
   Bounded 500-event ring buffer · Deduplication · Exponential Backoff
   Stale-Data Watchdog (>60s) · Visibility Pause · Snapshot Recovery
   ============================================================================ */
(function (global) {
  "use strict";

  const MAX_BUFFER = 500;
  const MAX_DEDUP = 1000;
  const STALE_AFTER_MS = 65000;
  const BASE_BACKOFF_MS = 1500;
  const MAX_BACKOFF_MS = 24000;

  const NAMED_EVENTS = [
    "brain.snapshot_complete",
    "brain.live_state",
    "brain.graph_delta",
    "brain.server_shutdown",
    "heartbeat",
    "tool.executed",
    "http.request",
    "agent.started",
    "agent.spawned",
    "agent.completed",
    "agent.failed",
    "mcp.call.started",
    "mcp.call.completed",
    "mcp.call.failed",
    "finding.created",
    "finding.recorded",
    "finding.verification.completed",
    "methodology.selected",
    "methodology.dispatched",
    "decision.recorded",
    "hypothesis.updated",
    "chain.transitioned",
    "operator.command",
    "budget.updated",
    "endpoint.discovered",
  ];

  const busState = {
    status: "connecting",     // live | stale | reconnecting | disconnected | connecting
    label: "Connecting",
    projectId: "",
    snapshotReady: false,
    lastMessageAt: 0,
    reconnectAttempt: 0,
    totalReceived: 0,
    droppedDuplicates: 0,
    buffer: [],
    dedupKeys: new Set(),
    dedupOrder: [],
  };

  let _es = null;
  let _reconnectTimer = null;
  let _watchdogTimer = null;
  let _closedIntentionally = false;
  const _eventSubscribers = new Set();
  const _statusSubscribers = new Set();

  function _notifyStatus(status, label) {
    busState.status = status;
    busState.label = label;
    const snap = {
      status,
      label,
      lastMessageAt: busState.lastMessageAt,
      reconnectAttempt: busState.reconnectAttempt,
      totalReceived: busState.totalReceived,
      bufferSize: busState.buffer.length,
    };
    _statusSubscribers.forEach((fn) => {
      try { fn(snap); } catch (_) {}
    });
  }

  function _recordEvent(eventType, payload) {
    const key = payload.event_id
      || `${eventType}|${payload.timestamp || ""}|${payload.summary || payload.message || ""}|${payload.run_id || ""}`;
    if (eventType !== "heartbeat" && eventType !== "brain.live_state") {
      if (busState.dedupKeys.has(key)) {
        busState.droppedDuplicates += 1;
        return null;
      }
      busState.dedupKeys.add(key);
      busState.dedupOrder.push(key);
      if (busState.dedupOrder.length > MAX_DEDUP) {
        const oldest = busState.dedupOrder.shift();
        busState.dedupKeys.delete(oldest);
      }
    }
    const item = {
      event_type: eventType,
      timestamp: payload.timestamp || new Date().toISOString(),
      summary: payload.summary || payload.message || eventType,
      project_id: payload.project_id || busState.projectId || "",
      payload,
      received_at: Date.now(),
    };
    if (eventType !== "heartbeat") {
      busState.buffer.unshift(item);
      if (busState.buffer.length > MAX_BUFFER) {
        busState.buffer.length = MAX_BUFFER;
      }
    }
    busState.totalReceived += 1;
    return item;
  }

  function _handleRaw(eventType, ev) {
    busState.lastMessageAt = Date.now();
    busState.reconnectAttempt = 0;
    if (busState.status !== "live") {
      _notifyStatus("live", "Live");
    }
    let payload = {};
    try {
      payload = ev && ev.data ? JSON.parse(ev.data) : {};
    } catch (_) {
      payload = {};
    }
    const effType = String(eventType || payload.event_type || payload.type || "event");
    if (effType === "brain.snapshot_complete") {
      busState.snapshotReady = true;
    } else if (effType === "brain.server_shutdown") {
      _notifyStatus("reconnecting", "Reconnecting");
      _scheduleReconnect();
      return;
    }
    const rec = _recordEvent(effType, payload);
    if (!rec) return;
    // Phase 6.9.2: Relay consolidated parent SSE stream into embedded #brain-iframe
    // so a browser tab never opens duplicate EventSource sockets.
    try {
      const bf = document.getElementById("brain-iframe");
      if (bf && bf.contentWindow) {
        bf.contentWindow.postMessage(
          { type: "strix:sse-relay", eventType: effType, payload },
          window.location.origin
        );
      }
    } catch (_) {}
    _eventSubscribers.forEach((fn) => {
      try { fn(effType, payload, rec, busState.snapshotReady); } catch (_) {}
    });
  }

  function _clearReconnect() {
    if (_reconnectTimer) {
      clearTimeout(_reconnectTimer);
      _reconnectTimer = null;
    }
  }

  function _closeSocket() {
    if (_es) {
      try { _es.close(); } catch (_) {}
      _es = null;
    }
  }

  function _scheduleReconnect() {
    if (_closedIntentionally || document.hidden) return;
    _clearReconnect();
    _closeSocket();
    busState.reconnectAttempt += 1;
    const delay = Math.min(MAX_BACKOFF_MS, BASE_BACKOFF_MS * Math.pow(2, Math.min(5, busState.reconnectAttempt - 1)));
    _notifyStatus("reconnecting", "Reconnecting");
    _reconnectTimer = setTimeout(() => {
      _reconnectTimer = null;
      if (!_closedIntentionally && !document.hidden) {
        connect(busState.projectId, true);
      }
    }, delay);
  }

  function _ensureWatchdog() {
    if (_watchdogTimer) return;
    _watchdogTimer = setInterval(() => {
      if (_closedIntentionally || document.hidden) return;
      if (_es && busState.status === "live" && busState.lastMessageAt > 0) {
        if ((Date.now() - busState.lastMessageAt) > STALE_AFTER_MS) {
          _notifyStatus("stale", "Stale");
        }
      }
    }, 10000);
  }

  function connect(projectId, forceReconnect) {
    const pid = String(projectId || "");
    if (_es && !forceReconnect && busState.projectId === pid) {
      return;
    }
    _closedIntentionally = false;
    _clearReconnect();
    _closeSocket();
    busState.projectId = pid;
    busState.snapshotReady = false;
    _ensureWatchdog();

    const url = pid
      ? `/api/brain/events?project_id=${encodeURIComponent(pid)}`
      : "/api/brain/events";

    try {
      const es = new EventSource(url);
      _es = es;
      es.onopen = () => {
        busState.lastMessageAt = Date.now();
        busState.reconnectAttempt = 0;
        _notifyStatus("live", "Live");
      };
      es.onmessage = (ev) => _handleRaw("message", ev);
      NAMED_EVENTS.forEach((evtName) => {
        es.addEventListener(evtName, (ev) => _handleRaw(evtName, ev));
      });
      es.onerror = () => {
        if (_es !== es) return;
        _scheduleReconnect();
      };
    } catch (_) {
      _notifyStatus("disconnected", "Disconnected");
    }
  }

  function disconnect() {
    _closedIntentionally = true;
    _clearReconnect();
    _closeSocket();
    if (_watchdogTimer) {
      clearInterval(_watchdogTimer);
      _watchdogTimer = null;
    }
    _notifyStatus("disconnected", "Disconnected");
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      _clearReconnect();
    } else if (!_closedIntentionally && (!_es || _es.readyState === EventSource.CLOSED)) {
      connect(busState.projectId, true);
    }
  });

  window.addEventListener("beforeunload", disconnect);
  window.addEventListener("pagehide", disconnect);

  global.StrixTelemetryBus = {
    connect,
    disconnect,
    subscribe(fn) {
      _eventSubscribers.add(fn);
      return () => _eventSubscribers.delete(fn);
    },
    onStatus(fn) {
      _statusSubscribers.add(fn);
      try {
        fn({
          status: busState.status,
          label: busState.label,
          lastMessageAt: busState.lastMessageAt,
          reconnectAttempt: busState.reconnectAttempt,
          totalReceived: busState.totalReceived,
          bufferSize: busState.buffer.length,
        });
      } catch (_) {}
      return () => _statusSubscribers.delete(fn);
    },
    getState() {
      return {
        status: busState.status,
        label: busState.label,
        projectId: busState.projectId,
        snapshotReady: busState.snapshotReady,
        lastMessageAt: busState.lastMessageAt,
        reconnectAttempt: busState.reconnectAttempt,
        totalReceived: busState.totalReceived,
        droppedDuplicates: busState.droppedDuplicates,
        bufferSize: busState.buffer.length,
        maxBuffer: MAX_BUFFER,
      };
    },
    getRecentEvents(limit) {
      const n = Math.max(1, Math.min(MAX_BUFFER, Number(limit) || 100));
      return busState.buffer.slice(0, n);
    },
  };
})(window);
