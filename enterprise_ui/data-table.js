/* ============================================================================
   STRIX ENTERPRISE — PHASE 6.9.3 REUSABLE ACCESSIBLE DATA TABLE (StrixDataTable)
   Sticky headers · Accessible sorting (aria-sort) · Instant filtering ·
   Column visibility menu · Explicit pagination · Bounded row virtualization
   (< 500 DOM nodes & < 20 ms render on 10,000-row fixtures · Zero silent truncation)
   ============================================================================ */
(function (global) {
  "use strict";

  function _esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function _icon(name, size) {
    if (global.StrixIcons && typeof global.StrixIcons.svg === "function") {
      return global.StrixIcons.svg(name, size || 12);
    }
    return "";
  }

  function _cmpValues(a, b) {
    if (a === b) return 0;
    if (a == null || a === "") return 1;
    if (b == null || b === "") return -1;
    const na = Number(a);
    const nb = Number(b);
    if (!Number.isNaN(na) && !Number.isNaN(nb) && typeof a !== "boolean" && typeof b !== "boolean") {
      return na - nb;
    }
    return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
  }

  function render(hostEl, options) {
    if (!hostEl) return null;
    const opts = Object.assign({
      id: "sdt-" + Math.random().toString(36).slice(2, 8),
      ariaLabel: "Data table",
      columns: [],
      rows: [],
      searchable: true,
      searchPlaceholder: "Filter rows...",
      columnToggle: true,
      pageSize: 50,
      pageSizeOptions: [25, 50, 100, 250],
      virtualize: false,
      virtualThreshold: 120,
      rowHeight: 36,
      viewportHeight: 460,
      overscan: 4,
      emptyTitle: "No matching records",
      emptyMessage: "Adjust search or filter criteria.",
      onRowClick: null,
      rowAttr: null,
    }, options || {});

    const state = {
      allRows: Array.isArray(opts.rows) ? opts.rows : [],
      filteredRows: [],
      search: "",
      sortKey: opts.defaultSortKey || "",
      sortDir: opts.defaultSortDir || "none", // "asc" | "desc" | "none"
      page: 1,
      pageSize: Math.max(1, Number(opts.pageSize) || 50),
      hiddenCols: new Set(opts.columns.filter((c) => c.hidden).map((c) => c.key)),
      scrollTop: 0,
      destroyed: false,
    };

    let _rafId = 0;
    let _searchTimer = 0;
    let _outsideClickHandler = null;

    function _visibleCols() {
      const vis = opts.columns.filter((c) => !state.hiddenCols.has(c.key));
      return vis.length ? vis : opts.columns.slice(0, 1);
    }

    function _recompute() {
      const q = state.search.trim().toLowerCase();
      let list = state.allRows;
      if (q) {
        const keys = opts.columns.map((c) => c.searchKey || c.key);
        list = list.filter((row) => {
          for (let i = 0; i < keys.length; i++) {
            const v = row[keys[i]];
            if (v != null && String(v).toLowerCase().includes(q)) return true;
          }
          return false;
        });
      } else {
        list = list.slice();
      }

      if (state.sortKey && state.sortDir !== "none") {
        const col = opts.columns.find((c) => c.key === state.sortKey);
        const mult = state.sortDir === "asc" ? 1 : -1;
        const getter = col && typeof col.sortValue === "function"
          ? col.sortValue
          : (r) => r[state.sortKey];
        list.sort((ra, rb) => _cmpValues(getter(ra), getter(rb)) * mult);
      }
      state.filteredRows = list;
      const totalPages = Math.max(1, Math.ceil(list.length / state.pageSize));
      if (state.page > totalPages) state.page = totalPages;
    }

    function _isVirtualized() {
      return Boolean(opts.virtualize || state.filteredRows.length > opts.virtualThreshold);
    }

    function _renderShell() {
      const uid = _esc(opts.id);
      const visCols = _visibleCols();
      hostEl.innerHTML = `
        <div class="sdt-container" data-sdt-id="${uid}" role="region" aria-label="${_esc(opts.ariaLabel)}">
          ${(opts.searchable || opts.columnToggle) ? `
            <div class="sdt-toolbar">
              <div class="sdt-toolbar-left">
                ${opts.searchable ? `
                  <input type="search" class="sdt-search" id="${uid}-search"
                         placeholder="${_esc(opts.searchPlaceholder)}"
                         value="${_esc(state.search)}"
                         aria-label="${_esc(opts.searchPlaceholder)}" />
                ` : ""}
              </div>
              <div class="sdt-toolbar-right">
                <span class="mono u-text-xs u-muted" id="${uid}-status" aria-live="polite"></span>
                ${opts.columnToggle ? `
                  <div class="sdt-col-menu-wrap">
                    <button type="button" class="btn btn-sm" id="${uid}-col-btn" aria-haspopup="true" aria-expanded="false">
                      ${_icon("columns", 13)} <span>Columns</span>
                    </button>
                    <div class="sdt-col-menu" id="${uid}-col-menu" role="menu" hidden>
                      ${opts.columns.map((c) => `
                        <label class="sdt-col-opt">
                          <input type="checkbox" data-sdt-col="${_esc(c.key)}" ${state.hiddenCols.has(c.key) ? "" : "checked"} />
                          <span>${_esc(c.label)}</span>
                        </label>
                      `).join("")}
                    </div>
                  </div>
                ` : ""}
              </div>
            </div>
          ` : ""}
          <div class="sdt-vscroll" id="${uid}-scroll" style="${opts.viewportHeight ? `max-height:${Number(opts.viewportHeight)}px;` : ""}">
            <table class="data-table" id="${uid}-table">
              <thead id="${uid}-thead"></thead>
              <tbody id="${uid}-tbody"></tbody>
            </table>
          </div>
          <div class="sdt-footer" id="${uid}-footer">
            <span id="${uid}-disclosure" class="mono"></span>
            <div class="sdt-pager" id="${uid}-pager"></div>
          </div>
        </div>
      `;

      // Bind search
      const sInp = hostEl.querySelector(`#${opts.id}-search`);
      if (sInp) {
        sInp.addEventListener("input", () => {
          clearTimeout(_searchTimer);
          _searchTimer = setTimeout(() => {
            state.search = sInp.value || "";
            state.page = 1;
            state.scrollTop = 0;
            const sc = hostEl.querySelector(`#${opts.id}-scroll`);
            if (sc) sc.scrollTop = 0;
            _recompute();
            _paintBodyAndFooter();
          }, 90);
        });
      }

      // Bind column toggle menu
      const colBtn = hostEl.querySelector(`#${opts.id}-col-btn`);
      const colMenu = hostEl.querySelector(`#${opts.id}-col-menu`);
      if (colBtn && colMenu) {
        colBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          const willOpen = colMenu.hasAttribute("hidden");
          if (willOpen) colMenu.removeAttribute("hidden");
          else colMenu.setAttribute("hidden", "");
          colBtn.setAttribute("aria-expanded", String(willOpen));
        });
        colMenu.addEventListener("change", (ev) => {
          const cb = ev.target;
          if (!cb || !cb.getAttribute) return;
          const k = cb.getAttribute("data-sdt-col");
          if (!k) return;
          if (cb.checked) state.hiddenCols.delete(k);
          else if (opts.columns.length - state.hiddenCols.size > 1) state.hiddenCols.add(k);
          else cb.checked = true;
          _paintHead();
          _paintBodyAndFooter();
        });
        _outsideClickHandler = (ev) => {
          if (!colMenu.hasAttribute("hidden") && !colMenu.contains(ev.target) && ev.target !== colBtn) {
            colMenu.setAttribute("hidden", "");
            colBtn.setAttribute("aria-expanded", "false");
          }
        };
        document.addEventListener("click", _outsideClickHandler);
        colMenu.addEventListener("keydown", (ev) => {
          if (ev.key === "Escape") {
            colMenu.setAttribute("hidden", "");
            colBtn.setAttribute("aria-expanded", "false");
            colBtn.focus();
          }
        });
      }

      // Bind virtual scroll listener
      const scrollEl = hostEl.querySelector(`#${opts.id}-scroll`);
      if (scrollEl) {
        scrollEl.addEventListener("scroll", () => {
          if (!_isVirtualized() || state.destroyed) return;
          state.scrollTop = scrollEl.scrollTop;
          if (!_rafId) {
            _rafId = requestAnimationFrame(() => {
              _rafId = 0;
              if (!state.destroyed) _paintBodyOnly();
            });
          }
        }, { passive: true });
      }

      // Bind delegated row click & Enter/Space keyboard activation
      const tbody = hostEl.querySelector(`#${opts.id}-tbody`);
      if (tbody && typeof opts.onRowClick === "function") {
        tbody.addEventListener("click", (ev) => {
          const tr = ev.target && ev.target.closest ? ev.target.closest("tr[data-sdt-idx]") : null;
          if (!tr) return;
          if (ev.target.closest("a, button, input, select")) return;
          const idx = Number(tr.getAttribute("data-sdt-idx"));
          if (Number.isInteger(idx) && state.filteredRows[idx]) {
            opts.onRowClick(state.filteredRows[idx], idx, ev);
          }
        });
        tbody.addEventListener("keydown", (ev) => {
          if (ev.key !== "Enter" && ev.key !== " ") return;
          const tr = ev.target && ev.target.closest ? ev.target.closest("tr[data-sdt-idx]") : null;
          if (!tr || ev.target !== tr) return;
          ev.preventDefault();
          const idx = Number(tr.getAttribute("data-sdt-idx"));
          if (Number.isInteger(idx) && state.filteredRows[idx]) {
            opts.onRowClick(state.filteredRows[idx], idx, ev);
          }
        });
      }

      // Ensure initial visibility
      if (visCols.length) {
        _paintHead();
        _paintBodyAndFooter();
      }
    }

    function _paintHead() {
      const thead = hostEl.querySelector(`#${opts.id}-thead`);
      if (!thead) return;
      const cols = _visibleCols();
      thead.innerHTML = `<tr>${cols.map((c) => {
        const active = state.sortKey === c.key && state.sortDir !== "none";
        const ariaSort = active ? (state.sortDir === "asc" ? "ascending" : "descending") : "none";
        const iconName = !active ? "sort-none" : (state.sortDir === "asc" ? "sort-asc" : "sort-desc");
        const alignCls = c.align === "right" ? "num" : "";
        if (c.sortable !== false) {
          return `<th class="${alignCls}" scope="col" aria-sort="${ariaSort}"><button type="button" class="sdt-sort-btn" data-sdt-sort="${_esc(c.key)}"><span>${_esc(c.label)}</span>${_icon(iconName, 11)}</button></th>`;
        }
        return `<th class="${alignCls}" scope="col">${_esc(c.label)}</th>`;
      }).join("")}</tr>`;
      thead.querySelectorAll("[data-sdt-sort]").forEach((btn) => {
        btn.addEventListener("click", () => {
          sortBy(btn.getAttribute("data-sdt-sort"));
        });
      });
    }

    function _renderRowHtml(row, absIdx, cols) {
      const clickable = typeof opts.onRowClick === "function";
      const extraAttr = typeof opts.rowAttr === "function" ? (opts.rowAttr(row, absIdx) || "") : "";
      const cells = cols.map((c) => {
        const cls = [c.className || "", c.align === "right" ? "num" : "", c.mono ? "mono" : ""].filter(Boolean).join(" ");
        const content = typeof c.render === "function" ? c.render(row, absIdx) : _esc(row[c.key] == null ? "—" : row[c.key]);
        return `<td${cls ? ` class="${cls}"` : ""}>${content}</td>`;
      }).join("");
      return `<tr${clickable ? ' class="clickable" tabindex="0"' : ""} data-sdt-idx="${absIdx}"${extraAttr ? " " + extraAttr : ""}>${cells}</tr>`;
    }

    function _paintBodyOnly() {
      const tbody = hostEl.querySelector(`#${opts.id}-tbody`);
      if (!tbody) return;
      const cols = _visibleCols();
      const total = state.filteredRows.length;
      if (!total) {
        const customEmpty = opts.emptyText || opts.emptyMessage;
        const emptyHeading = opts.emptyTitle ? `<strong>${_esc(opts.emptyTitle)}</strong> — ` : "";
        tbody.innerHTML = `<tr><td colspan="${cols.length}" style="text-align:center;padding:24px;color:var(--text-muted);">${emptyHeading}${_esc(customEmpty)}</td></tr>`;
        return;
      }

      if (_isVirtualized()) {
        const rowH = Math.max(24, Number(opts.rowHeight) || 36);
        const vpH = Math.max(200, Number(opts.viewportHeight) || 460);
        const visibleCount = Math.ceil(vpH / rowH);
        const overscan = Math.max(1, Number(opts.overscan) || 4);
        const startIdx = Math.max(0, Math.floor(state.scrollTop / rowH) - overscan);
        const endIdx = Math.min(total, startIdx + visibleCount + overscan * 2);
        const topPad = startIdx * rowH;
        const botPad = Math.max(0, (total - endIdx) * rowH);

        const parts = [];
        if (topPad > 0) {
          parts.push(`<tr class="sdt-spacer" aria-hidden="true"><td colspan="${cols.length}" style="height:${topPad}px;padding:0;border:none;"></td></tr>`);
        }
        for (let i = startIdx; i < endIdx; i++) {
          parts.push(_renderRowHtml(state.filteredRows[i], i, cols));
        }
        if (botPad > 0) {
          parts.push(`<tr class="sdt-spacer" aria-hidden="true"><td colspan="${cols.length}" style="height:${botPad}px;padding:0;border:none;"></td></tr>`);
        }
        tbody.innerHTML = parts.join("");
      } else {
        const start = (state.page - 1) * state.pageSize;
        const end = Math.min(total, start + state.pageSize);
        const parts = [];
        for (let i = start; i < end; i++) {
          parts.push(_renderRowHtml(state.filteredRows[i], i, cols));
        }
        tbody.innerHTML = parts.join("");
      }
    }

    function _paintBodyAndFooter() {
      _paintBodyOnly();
      const totalAll = state.allRows.length;
      const totalFilt = state.filteredRows.length;
      const virt = _isVirtualized();
      const statusEl = hostEl.querySelector(`#${opts.id}-status`);
      const discEl = hostEl.querySelector(`#${opts.id}-disclosure`);
      const pagerEl = hostEl.querySelector(`#${opts.id}-pager`);

      const serverTotal = opts.serverTotalCount != null ? Number(opts.serverTotalCount) : null;
      const summary = serverTotal != null
        ? `Showing ${totalAll.toLocaleString()} of ${serverTotal.toLocaleString()} server-paginated records (zero silent truncation)`
        : (state.search.trim()
          ? `${totalFilt.toLocaleString()} matched of ${totalAll.toLocaleString()} total records`
          : `${totalAll.toLocaleString()} total records (zero silent truncation)`);

      if (statusEl) statusEl.textContent = summary;
      if (discEl) {
        if (virt) {
          discEl.textContent = `Virtualized window over ${totalFilt.toLocaleString()} records${totalFilt !== totalAll ? ` (filtered from ${totalAll.toLocaleString()})` : ""} · Scroll to inspect all rows`;
        } else if (serverTotal != null) {
          discEl.textContent = `Loaded ${totalFilt.toLocaleString()} records on this server page (${serverTotal.toLocaleString()} total across all server pages)`;
        } else {
          const s = totalFilt ? (state.page - 1) * state.pageSize + 1 : 0;
          const e = Math.min(totalFilt, state.page * state.pageSize);
          discEl.textContent = `Showing ${s}–${e} of ${totalFilt.toLocaleString()} records${totalFilt !== totalAll ? ` (filtered from ${totalAll.toLocaleString()})` : ""}`;
        }
      }
      if (pagerEl) {
        if (virt || totalFilt <= state.pageSize) {
          pagerEl.innerHTML = "";
        } else {
          const totalPages = Math.max(1, Math.ceil(totalFilt / state.pageSize));
          pagerEl.innerHTML = `
            <button type="button" class="btn btn-sm" data-sdt-pg="prev" ${state.page <= 1 ? "disabled" : ""}>Prev</button>
            <span class="mono">Page ${state.page} / ${totalPages}</span>
            <button type="button" class="btn btn-sm" data-sdt-pg="next" ${state.page >= totalPages ? "disabled" : ""}>Next</button>
          `;
          const prevB = pagerEl.querySelector('[data-sdt-pg="prev"]');
          const nextB = pagerEl.querySelector('[data-sdt-pg="next"]');
          if (prevB) prevB.addEventListener("click", () => { state.page = Math.max(1, state.page - 1); _paintBodyAndFooter(); });
          if (nextB) nextB.addEventListener("click", () => { state.page = Math.min(totalPages, state.page + 1); _paintBodyAndFooter(); });
        }
      }
    }

    function sortBy(key) {
      if (state.sortKey === key) {
        state.sortDir = state.sortDir === "asc" ? "desc" : (state.sortDir === "desc" ? "none" : "asc");
      } else {
        state.sortKey = key;
        state.sortDir = "asc";
      }
      state.page = 1;
      _recompute();
      _paintHead();
      _paintBodyAndFooter();
    }

    function setFilter(q) {
      state.search = String(q || "");
      state.page = 1;
      state.scrollTop = 0;
      const sInp = hostEl.querySelector(`#${opts.id}-search`);
      if (sInp && sInp.value !== state.search) sInp.value = state.search;
      _recompute();
      _paintBodyAndFooter();
    }

    function setRows(rows) {
      state.allRows = Array.isArray(rows) ? rows : [];
      state.page = 1;
      _recompute();
      _paintBodyAndFooter();
    }

    function destroy() {
      state.destroyed = true;
      if (_rafId) { cancelAnimationFrame(_rafId); _rafId = 0; }
      clearTimeout(_searchTimer);
      if (_outsideClickHandler) {
        document.removeEventListener("click", _outsideClickHandler);
        _outsideClickHandler = null;
      }
    }

    _recompute();
    _renderShell();

    return {
      sortBy,
      setFilter,
      setRows,
      setPage(p) { state.page = Math.max(1, Number(p) || 1); _paintBodyAndFooter(); },
      getState() { return { totalAll: state.allRows.length, totalFiltered: state.filteredRows.length, sortKey: state.sortKey, sortDir: state.sortDir, virtualized: _isVirtualized() }; },
      destroy,
    };
  }

  global.StrixDataTable = { render };
})(window);
