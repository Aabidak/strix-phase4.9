/* ============================================================================
   STRIX ENTERPRISE — CENTRALIZED 10-THEME REGISTRY & PREFERENCE ENGINE
   Zero-FOUC · Live Preview · Cross-Frame Broadcast (Overview + Visual Brain)
   ============================================================================ */
(function (global) {
  "use strict";

  const STORAGE_KEY = "strix_enterprise_ui_prefs_v1";
  const DEFAULT_THEME_ID = "black-diamond";

  const STRIX_THEMES = [
    {
      id: "imperial-burgundy",
      index: 1,
      name: "Imperial Burgundy & Rose Gold",
      shortName: "Imperial Burgundy",
      isDefault: false,
      description: "Matte burgundy-black surfaces, deep burgundy selection states, brushed rose gold accents and warm platinum typography.",
      bg: "#100C11",
      sidebar: "#191219",
      card: "#231A23",
      elevated: "#32222E",
      border: "#49323F",
      accentPrimary: "#A34866",
      accentSecondary: "#E2BAA7",
      textPrimary: "#F4EEEC",
      textSecondary: "#C3B7C2",
      canvasBg: "#100C11",
      spotA: "rgba(163, 72, 102, 0.10)",
      spotB: "rgba(226, 186, 167, 0.04)",
      gridStroke: "rgba(73, 50, 63, 0.42)",
    },
    {
      id: "black-diamond",
      index: 2,
      name: "Black Diamond (Obsidian Precision)",
      shortName: "Obsidian Precision",
      isDefault: true,
      isLight: false,
      description: "Primary Phase 6.9.3 Obsidian Precision dark palette — refined Black Diamond charcoal-slate surfaces with restrained cyan accents and AAA typography.",
      bg: "#090C11",
      sidebar: "#0D1118",
      card: "#121722",
      elevated: "#1A2232",
      border: "rgba(148, 163, 184, 0.22)",
      accentPrimary: "#38BDF8",
      accentSecondary: "#7DD3FC",
      textPrimary: "#F1F5F9",
      textSecondary: "#B6C2D4",
      canvasBg: "#090C11",
      spotA: "rgba(56, 189, 248, 0.07)",
      spotB: "rgba(125, 211, 252, 0.03)",
      gridStroke: "rgba(148, 163, 184, 0.16)",
    },
    {
      id: "royal-sapphire",
      index: 3,
      name: "Royal Sapphire",
      shortName: "Royal Sapphire",
      isDefault: false,
      description: "Deep maritime navy architecture with royal cobalt controls and clean cyan analytical markers.",
      bg: "#080F25",
      sidebar: "#142340",
      card: "#203659",
      elevated: "#2A4570",
      border: "#314E7A",
      accentPrimary: "#4169E1",
      accentSecondary: "#56CCF2",
      textPrimary: "#F1F5FF",
      textSecondary: "#ADC0DF",
      canvasBg: "#080F25",
      spotA: "rgba(65, 105, 225, 0.10)",
      spotB: "rgba(86, 204, 242, 0.04)",
      gridStroke: "rgba(49, 78, 122, 0.45)",
    },
    {
      id: "emerald-titanium",
      index: 4,
      name: "Emerald Titanium",
      shortName: "Emerald Titanium",
      isDefault: false,
      description: "Deep titanium-jade workspace with clinical emerald indicators and restrained seafoam secondary accents.",
      bg: "#081815",
      sidebar: "#102822",
      card: "#1A3C34",
      elevated: "#234D43",
      border: "#2B594E",
      accentPrimary: "#10B981",
      accentSecondary: "#5EEAD4",
      textPrimary: "#E7F5EF",
      textSecondary: "#A2C7BC",
      canvasBg: "#081815",
      spotA: "rgba(16, 185, 129, 0.09)",
      spotB: "rgba(94, 234, 212, 0.03)",
      gridStroke: "rgba(43, 89, 78, 0.44)",
    },
    {
      id: "obsidian-gold",
      index: 5,
      name: "Obsidian & Champagne Gold",
      shortName: "Obsidian Gold",
      isDefault: false,
      description: "Matte charcoal-obsidian surfaces paired with understated champagne gold executive accents.",
      bg: "#0C0D10",
      sidebar: "#191C23",
      card: "#292D36",
      elevated: "#343944",
      border: "#3E4452",
      accentPrimary: "#C9A96E",
      accentSecondary: "#EAD8B5",
      textPrimary: "#F8F7F4",
      textSecondary: "#B8B5AE",
      canvasBg: "#0C0D10",
      spotA: "rgba(201, 169, 110, 0.09)",
      spotB: "rgba(234, 216, 181, 0.03)",
      gridStroke: "rgba(62, 68, 82, 0.44)",
    },
    {
      id: "imperial-amethyst",
      index: 6,
      name: "Imperial Amethyst",
      shortName: "Imperial Amethyst",
      isDefault: false,
      description: "Deep plum-indigo hierarchy with disciplined violet active states and cool lavender typography support.",
      bg: "#100B24",
      sidebar: "#211638",
      card: "#32244D",
      elevated: "#3F2E61",
      border: "#4B3870",
      accentPrimary: "#8B5CF6",
      accentSecondary: "#C4B5FD",
      textPrimary: "#F5F0FF",
      textSecondary: "#BEB3D9",
      canvasBg: "#100B24",
      spotA: "rgba(139, 92, 246, 0.10)",
      spotB: "rgba(196, 181, 253, 0.04)",
      gridStroke: "rgba(75, 56, 112, 0.44)",
    },
    {
      id: "dark-malachite",
      index: 7,
      name: "Dark Malachite & Antique Gold",
      shortName: "Dark Malachite",
      isDefault: false,
      description: "Forest-malachite slate panels accented with antique brass gold and balanced emerald controls.",
      bg: "#071510",
      sidebar: "#11271E",
      card: "#203B2D",
      elevated: "#2A4C3A",
      border: "#335744",
      accentPrimary: "#39A87B",
      accentSecondary: "#C6A66B",
      textPrimary: "#EDF5EF",
      textSecondary: "#A9C2B3",
      canvasBg: "#071510",
      spotA: "rgba(57, 168, 123, 0.09)",
      spotB: "rgba(198, 166, 107, 0.04)",
      gridStroke: "rgba(51, 87, 68, 0.44)",
    },
    {
      id: "petroleum-copper",
      index: 8,
      name: "Petroleum Blue & Copper",
      shortName: "Petroleum Copper",
      isDefault: false,
      description: "Deep petroleum teal surfaces contrasted with brushed copper focal points for sustained SOC readability.",
      bg: "#081A22",
      sidebar: "#102A36",
      card: "#1C3D49",
      elevated: "#254E5E",
      border: "#2D5869",
      accentPrimary: "#368FAD",
      accentSecondary: "#CF956D",
      textPrimary: "#E9F4F6",
      textSecondary: "#A6C3CC",
      canvasBg: "#081A22",
      spotA: "rgba(54, 143, 173, 0.09)",
      spotB: "rgba(207, 149, 109, 0.04)",
      gridStroke: "rgba(45, 88, 105, 0.44)",
    },
    {
      id: "midnight-aurora",
      index: 9,
      name: "Midnight Aurora",
      shortName: "Midnight Aurora",
      isDefault: false,
      description: "Nordic midnight-blue layers paired with restrained iris-violet and clear glacier teal indicators.",
      bg: "#090E20",
      sidebar: "#141C32",
      card: "#222B46",
      elevated: "#2C3859",
      border: "#36446B",
      accentPrimary: "#9874E8",
      accentSecondary: "#46CFC5",
      textPrimary: "#EEF2FF",
      textSecondary: "#B1BCD9",
      canvasBg: "#090E20",
      spotA: "rgba(152, 116, 232, 0.09)",
      spotB: "rgba(70, 207, 197, 0.04)",
      gridStroke: "rgba(54, 68, 107, 0.44)",
    },
    {
      id: "royal-indigo",
      index: 10,
      name: "Royal Indigo & Champagne",
      shortName: "Royal Indigo",
      isDefault: false,
      description: "Structured indigo-slate surfaces balanced with warm champagne highlights for boardroom presentations.",
      bg: "#0D1026",
      sidebar: "#191D39",
      card: "#292E50",
      elevated: "#343A64",
      border: "#414878",
      accentPrimary: "#7775DB",
      accentSecondary: "#D4B883",
      textPrimary: "#F4F2FF",
      textSecondary: "#B9B7D9",
      canvasBg: "#0D1026",
      spotA: "rgba(119, 117, 219, 0.09)",
      spotB: "rgba(212, 184, 131, 0.04)",
      gridStroke: "rgba(65, 72, 120, 0.44)",
    },
    {
      id: "daylight-clarity",
      index: 11,
      name: "Daylight Clarity (Optional Light)",
      shortName: "Daylight Clarity",
      isDefault: false,
      isLight: true,
      description: "Optional Phase 6.9.3 enterprise light theme with crisp neutral slate surfaces, AAA dark-ink typography, and restrained sky-blue accents.",
      bg: "#F5F7FA",
      sidebar: "#FFFFFF",
      card: "#FFFFFF",
      elevated: "#FFFFFF",
      border: "#CBD5E1",
      accentPrimary: "#0369A1",
      accentSecondary: "#075985",
      textPrimary: "#0F172A",
      textSecondary: "#334155",
      canvasBg: "#F8FAFC",
      spotA: "rgba(2, 132, 199, 0.06)",
      spotB: "rgba(3, 105, 161, 0.03)",
      gridStroke: "#E2E8F0",
    },
  ];

  const THEME_BY_ID = Object.fromEntries(STRIX_THEMES.map((t) => [t.id, t]));

  const DEFAULT_PREFS = {
    theme: DEFAULT_THEME_ID,
    density: "comfortable",       // comfortable | compact
    sidebarCollapsed: false,
    navCollapsedGroups: [],
    reducedMotion: false,
    graphAnimations: true,
    presentationMode: false,
    presentationRedaction: true,
    presentationDemoData: false,
  };

  let _previewThemeId = null;
  let _listeners = [];

  function getTheme(themeId) {
    return THEME_BY_ID[themeId] || THEME_BY_ID[DEFAULT_THEME_ID];
  }

  function loadPrefs() {
    try {
      const raw = global.localStorage && global.localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") {
          const merged = Object.assign({}, DEFAULT_PREFS, parsed);
          if (!THEME_BY_ID[merged.theme]) merged.theme = DEFAULT_THEME_ID;
          return merged;
        }
      }
    } catch (_) {}
    return Object.assign({}, DEFAULT_PREFS);
  }

  function savePrefs(partial, persistServer = true) {
    const cur = loadPrefs();
    const next = Object.assign({}, cur, partial || {});
    if (!THEME_BY_ID[next.theme]) next.theme = DEFAULT_THEME_ID;
    try {
      global.localStorage && global.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch (_) {}
    _previewThemeId = null;
    applyToDocument(next);
    broadcastToFrames(next);
    notifyListeners(next);
    if (persistServer && typeof global.fetch === "function") {
      const hdrs = (global.StrixAuth && global.StrixAuth.buildHeaders)
        ? global.StrixAuth.buildHeaders({ "Content-Type": "application/json" }, true)
        : { "Content-Type": "application/json" };
      global.fetch("/api/ui/preferences", {
        method: "POST",
        headers: hdrs,
        body: JSON.stringify(next),
      }).catch(() => {});
    }
    return next;
  }

  function applyToDocument(prefs, overrideThemeId) {
    const p = prefs || loadPrefs();
    const theme = getTheme(overrideThemeId || p.theme);
    const root = global.document && global.document.documentElement;
    if (!root) return theme;
    root.setAttribute("data-strix-theme", theme.id);
    root.setAttribute("data-color-scheme", theme.isLight ? "light" : "dark");
    root.setAttribute("data-density", p.density === "compact" ? "compact" : "comfortable");
    root.setAttribute("data-reduced-motion", p.reducedMotion ? "true" : "false");
    root.setAttribute("data-presentation", p.presentationMode ? "true" : "false");
    root.setAttribute("data-graph-animations", p.graphAnimations === false ? "false" : "true");
    return theme;
  }

  function getComputedPalette() {
    const root = global.document && global.document.documentElement;
    const cs = root ? global.getComputedStyle(root) : null;
    const g = (k, fb) => (cs ? (cs.getPropertyValue(k).trim() || fb) : fb);
    const cur = getTheme(root ? root.getAttribute("data-strix-theme") : DEFAULT_THEME_ID);
    return {
      themeId: cur.id,
      isLight: Boolean(cur.isLight),
      bg: g("--app-background", cur.bg),
      surface: g("--surface-primary", cur.card),
      elevated: g("--surface-elevated", cur.elevated),
      border: g("--border-default", cur.border),
      borderSubtle: g("--border-subtle", cur.gridStroke),
      textPrimary: g("--text-primary", cur.textPrimary),
      textSecondary: g("--text-secondary", cur.textSecondary),
      textMuted: g("--text-muted", cur.textSecondary),
      accentPrimary: g("--accent-primary", cur.accentPrimary),
      accentSecondary: g("--accent-secondary", cur.accentSecondary),
      chartGrid: g("--chart-grid", cur.gridStroke),
      success: g("--status-success", cur.isLight ? "#15803D" : "#4ADE80"),
      warning: g("--status-warning", cur.isLight ? "#92400E" : "#FBBF24"),
      error: g("--status-error", cur.isLight ? "#B91C1C" : "#FCA5A5"),
      info: g("--status-info", cur.isLight ? "#0369A1" : "#7DD3FC"),
      review: g("--status-review", cur.isLight ? "#6D28D9" : "#C4B5FD"),
      sevCritical: g("--sev-critical", cur.isLight ? "#B91C1C" : "#FCA5A5"),
      sevHigh: g("--sev-high", cur.isLight ? "#9A3412" : "#FDBA74"),
      sevMedium: g("--sev-medium", cur.isLight ? "#854D0E" : "#FDE047"),
      sevLow: g("--sev-low", cur.isLight ? "#1D4ED8" : "#93C5FD"),
      sevInfo: g("--sev-info", cur.isLight ? "#334155" : "#CBD5E1"),
    };
  }

  function broadcastToFrames(prefs, overrideThemeId) {
    const p = prefs || loadPrefs();
    const theme = getTheme(overrideThemeId || p.theme);
    const msg = {
      type: "strix:theme-sync",
      themeId: theme.id,
      theme,
      prefs: p,
    };
    try {
      const frames = global.document ? global.document.querySelectorAll("iframe") : [];
      frames.forEach((f) => {
        try {
          if (f.contentWindow) f.contentWindow.postMessage(msg, global.location.origin);
        } catch (_) {}
      });
    } catch (_) {}
  }

  function previewTheme(themeId) {
    const t = getTheme(themeId);
    _previewThemeId = t.id;
    const prefs = loadPrefs();
    applyToDocument(prefs, t.id);
    broadcastToFrames(prefs, t.id);
    notifyListeners(Object.assign({}, prefs, { theme: t.id, _isPreview: true }));
    return t;
  }

  function cancelPreview() {
    _previewThemeId = null;
    const prefs = loadPrefs();
    applyToDocument(prefs);
    broadcastToFrames(prefs);
    notifyListeners(prefs);
    return getTheme(prefs.theme);
  }

  function applyTheme(themeId) {
    return savePrefs({ theme: getTheme(themeId).id }, true);
  }

  function restoreDefault() {
    return savePrefs(Object.assign({}, DEFAULT_PREFS), true);
  }

  function onChange(fn) {
    if (typeof fn === "function") _listeners.push(fn);
    return () => {
      _listeners = _listeners.filter((x) => x !== fn);
    };
  }

  function notifyListeners(prefs) {
    const theme = getTheme(prefs.theme);
    _listeners.forEach((fn) => {
      try { fn({ theme, prefs }); } catch (_) {}
    });
  }

  async function syncFromServer() {
    try {
      const hdrs = (global.StrixAuth && global.StrixAuth.buildHeaders)
        ? global.StrixAuth.buildHeaders({ Accept: "application/json" }, false)
        : {};
      const r = await global.fetch("/api/ui/preferences", { cache: "no-store", headers: hdrs });
      if (!r.ok) return loadPrefs();
      const srv = await r.json();
      if (srv && typeof srv === "object" && srv.theme && THEME_BY_ID[srv.theme]) {
        const local = loadPrefs();
        // Server wins only if local had never been saved
        const hasLocal = !!(global.localStorage && global.localStorage.getItem(STORAGE_KEY));
        if (!hasLocal) {
          return savePrefs(srv, false);
        }
        return local;
      }
    } catch (_) {}
    return loadPrefs();
  }

  // Listen to cross-tab storage updates and parent->iframe theme broadcasts
  global.addEventListener("storage", (ev) => {
    if (ev.key === STORAGE_KEY) {
      const p = loadPrefs();
      applyToDocument(p);
      notifyListeners(p);
    }
  });

  global.addEventListener("message", (ev) => {
    if (ev.origin !== global.location.origin) return;
    if (ev.data && ev.data.type === "strix:theme-sync" && ev.data.themeId) {
      const p = Object.assign({}, loadPrefs(), ev.data.prefs || {});
      applyToDocument(p, ev.data.themeId);
      notifyListeners(Object.assign({}, p, { theme: ev.data.themeId }));
    }
  });

  // Apply immediately on script execution to prevent FOUC
  applyToDocument(loadPrefs());

  function setTheme(themeId, opts) {
    const persist = !(opts && opts.persist === false);
    if (!persist) {
      const t = getTheme(themeId);
      const prefs = Object.assign({}, loadPrefs(), { theme: t.id });
      applyToDocument(prefs, t.id);
      broadcastToFrames(prefs, t.id);
      notifyListeners(prefs);
      return t;
    }
    return applyTheme(themeId);
  }

  global.StrixThemeEngine = {
    DEFAULT_THEME_ID,
    THEMES: STRIX_THEMES,
    DARK_THEMES: STRIX_THEMES.filter((t) => !t.isLight),
    LIGHT_THEMES: STRIX_THEMES.filter((t) => Boolean(t.isLight)),
    THEME_BY_ID,
    getTheme,
    getThemes: () => STRIX_THEMES.slice(),
    getComputedPalette,
    isLightTheme: (id) => Boolean(getTheme(id || loadPrefs().theme).isLight),
    loadPrefs,
    savePrefs,
    applyTheme,
    setTheme,
    previewTheme,
    cancelPreview,
    restoreDefault,
    getPreviewThemeId: () => _previewThemeId,
    applyToDocument,
    broadcastToFrames,
    syncFromServer,
    onChange,
  };
})(window);
