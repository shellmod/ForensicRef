document.addEventListener("DOMContentLoaded", () => {
  const sidebar     = document.getElementById("sidebar");
  const mainContent = document.getElementById("main-content");
  const homeHero    = document.getElementById("home-hero");
  const overlay     = document.getElementById("detail-overlay");
  const detailPanel = document.getElementById("detail-panel");
  const searchOverlay = document.getElementById("search-overlay");
  const searchInput   = document.getElementById("search-input");
  const searchResults = document.getElementById("search-results");
  const navSearchBtn  = document.getElementById("nav-search-btn");

  let activeView = "all";

  // ===================== i18n =====================

  const LANG = {
    en: {
      allArtifacts: "All Artifacts", navigation: "Navigation", playbooks: "Playbooks",
      allPlaybooks: "All Playbooks", allTechniques: "All Techniques", bookmarks: "Bookmarks",
      myBookmarks: "My Bookmarks", noBookmarks: "No bookmarks yet. Click the bookmark icon on any artifact.",
      features: "Features", cheatsheet: "Cheatsheet", correlations: "Correlations",
      guides: "Guides", allGuides: "All Guides", stats: "Statistics",
      description: "Description", location: "Location", format: "Format",
      parsingTools: "Parsing Tools", evidenceAvailable: "Evidence Available",
      collectionCommands: "Collection Commands", mitreAttack: "MITRE ATT&CK",
      investigationQuestions: "Investigation Questions", notes: "Notes",
      searchPlaceholder: "Search artifacts, paths, tools, MITRE...",
      artifacts: "artifacts", steps: "steps", techniques: "techniques",
      backTo: "Back to", exportMd: "Export Markdown", exportCsv: "Export CSV",
      viewOnMitre: "View on MITRE ATT&CK", relatedPlaybooks: "Related Playbooks",
      correlationSets: "Correlation Sets", artifactCorrelation: "Artifact Correlation",
      correlationDesc: "Groups of artifacts that corroborate each other for stronger evidence",
      guidesDesc: "Practical forensic analysis guides and techniques",
      statsTitle: "Statistics Dashboard", heroSubtitle: "Multi-platform forensic artifacts reference.",
    },
    fr: {
      allArtifacts: "Tous les artefacts", navigation: "Navigation", playbooks: "Playbooks",
      allPlaybooks: "Tous les Playbooks", allTechniques: "Toutes les Techniques", bookmarks: "Favoris",
      myBookmarks: "Mes Favoris", noBookmarks: "Aucun favori. Cliquez sur l'icone favori d'un artefact.",
      features: "Fonctionnalites", cheatsheet: "Cheatsheet", correlations: "Correlations",
      guides: "Guides", allGuides: "Tous les Guides", stats: "Statistiques",
      description: "Description", location: "Emplacement", format: "Format",
      parsingTools: "Outils d'analyse", evidenceAvailable: "Preuves disponibles",
      collectionCommands: "Commandes de collecte", mitreAttack: "MITRE ATT&CK",
      investigationQuestions: "Questions d'investigation", notes: "Notes",
      searchPlaceholder: "Rechercher artefacts, chemins, outils, MITRE...",
      artifacts: "artefacts", steps: "etapes", techniques: "techniques",
      backTo: "Retour a", exportMd: "Exporter Markdown", exportCsv: "Exporter CSV",
      viewOnMitre: "Voir sur MITRE ATT&CK", relatedPlaybooks: "Playbooks lies",
      correlationSets: "Groupes de Correlation", artifactCorrelation: "Correlation d'artefacts",
      correlationDesc: "Groupes d'artefacts qui se corroborent pour des preuves solides",
      guidesDesc: "Guides et techniques d'analyse forensique",
      statsTitle: "Tableau de bord", heroSubtitle: "Reference multi-plateforme d'artefacts forensiques.",
    }
  };

  let currentLang = localStorage.getItem("fr-lang") || "en";
  function t(key) { return LANG[currentLang][key] || LANG.en[key] || key; }

  // ===================== BOOKMARKS =====================

  let bookmarks = JSON.parse(localStorage.getItem("fr-bookmarks") || "[]");

  function toggleBookmark(id) {
    const idx = bookmarks.indexOf(id);
    if (idx > -1) bookmarks.splice(idx, 1);
    else bookmarks.push(id);
    localStorage.setItem("fr-bookmarks", JSON.stringify(bookmarks));
    buildSidebar();
  }

  function isBookmarked(id) { return bookmarks.includes(id); }

  // ===================== PLATFORMS =====================

  const PLATFORMS = [
    { id: "windows", name: "Windows", icon: "\uD83E\uDE9F",
      categories: ["Execution", "File System", "Registry", "Event Logs", "Network", "User Activity", "Persistence"],
      description: "Registry, NTFS, event logs, persistence mechanisms" },
    { id: "linux", name: "Linux", icon: "\uD83D\uDC27",
      categories: ["Linux"], description: "System logs, authentication, cron, persistence" },
    { id: "macos", name: "macOS", icon: "\uD83C\uDF4E",
      categories: ["macOS"], description: "Unified Log, plist, FSEvents, TCC, Quarantine" }
  ];

  function getPlatformForCategory(catId) {
    return PLATFORMS.find(p => p.categories.includes(catId));
  }

  // ===================== MITRE INDEX =====================

  const MITRE_INDEX = {};
  ARTIFACTS.forEach(a => a.mitre.forEach(t => {
    if (!MITRE_INDEX[t]) MITRE_INDEX[t] = [];
    MITRE_INDEX[t].push(a);
  }));
  const MITRE_TECHNIQUES = Object.keys(MITRE_INDEX).sort();

  // ===================== THEME =====================

  const themeToggle = document.getElementById("theme-toggle");
  const saved = localStorage.getItem("vp-theme");
  if (saved) document.documentElement.setAttribute("data-theme", saved);

  themeToggle.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("vp-theme", next);
  });

  // ===================== SEARCH =====================

  function openSearch() {
    searchOverlay.classList.add("active");
    searchInput.value = "";
    searchInput.focus();
    renderSearchResults("");
  }
  function closeSearch() {
    searchOverlay.classList.remove("active");
    searchInput.value = "";
  }

  navSearchBtn.addEventListener("click", openSearch);
  searchOverlay.addEventListener("click", (e) => { if (e.target === searchOverlay) closeSearch(); });

  searchInput.addEventListener("input", () => renderSearchResults(searchInput.value.trim()));

  function renderSearchResults(q) {
    if (!q) { searchResults.innerHTML = `<div class="search-no-results">${t("searchPlaceholder")}</div>`; return; }
    const ql = q.toLowerCase();
    const matches = ARTIFACTS.filter(a =>
      a.name.toLowerCase().includes(ql) || a.description.toLowerCase().includes(ql) ||
      a.category.toLowerCase().includes(ql) || a.paths.some(p => p.toLowerCase().includes(ql)) ||
      a.tools.some(t => t.toLowerCase().includes(ql)) || a.mitre.some(m => m.toLowerCase().includes(ql))
    );
    const pbMatches = PLAYBOOKS.filter(pb =>
      pb.name.toLowerCase().includes(ql) || pb.description.toLowerCase().includes(ql)
    );
    if (!matches.length && !pbMatches.length) {
      searchResults.innerHTML = `<div class="search-no-results">No results for "${esc(q)}"</div>`;
      return;
    }
    let html = "";
    pbMatches.forEach(pb => {
      html += `<div class="search-result-item" data-playbook="${pb.id}"><span class="sr-cat">PLAYBOOK</span><span class="sr-name">${pb.icon} ${esc(pb.name)}</span></div>`;
    });
    matches.forEach(a => {
      const p = getPlatformForCategory(a.category);
      html += `<div class="search-result-item" data-id="${a.id}"><span class="sr-cat">${p ? p.icon + " " : ""}${a.category}</span><span class="sr-name">${esc(a.name)}</span></div>`;
    });
    searchResults.innerHTML = html;
    searchResults.querySelectorAll(".search-result-item").forEach(el => {
      el.addEventListener("click", () => {
        if (el.dataset.playbook) { closeSearch(); navigate("playbook-" + el.dataset.playbook); }
        else { const a = ARTIFACTS.find(x => x.id === el.dataset.id); if (a) { closeSearch(); showDetail(a); } }
      });
    });
  }

  // ===================== KEYBOARD NAV =====================

  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !searchOverlay.classList.contains("active") && document.activeElement.tagName !== "INPUT") { e.preventDefault(); openSearch(); }
    if (e.key === "Escape") { if (searchOverlay.classList.contains("active")) closeSearch(); else closeDetail(); }
    if ((e.ctrlKey || e.metaKey) && e.key === "k") { e.preventDefault(); openSearch(); }

    if (document.activeElement.tagName === "INPUT" || overlay.classList.contains("active") || searchOverlay.classList.contains("active")) return;

    const cards = mainContent.querySelectorAll(".artifact-card, .playbook-card, .mitre-grid-item");
    if (!cards.length) return;

    const focused = mainContent.querySelector(".card-focused");
    let idx = focused ? Array.from(cards).indexOf(focused) : -1;

    if (e.key === "j" || e.key === "ArrowDown") {
      e.preventDefault();
      if (focused) focused.classList.remove("card-focused");
      idx = Math.min(idx + 1, cards.length - 1);
      cards[idx].classList.add("card-focused");
      cards[idx].scrollIntoView({ block: "nearest" });
    } else if (e.key === "k" || e.key === "ArrowUp") {
      e.preventDefault();
      if (focused) focused.classList.remove("card-focused");
      idx = Math.max(idx - 1, 0);
      cards[idx].classList.add("card-focused");
      cards[idx].scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && focused) {
      e.preventDefault();
      focused.click();
    }
  });

  // ===================== NAVIGATE =====================

  function navigate(view) {
    activeView = view;
    homeHero.style.display = "none";
    buildSidebar();
    renderView();
    window.scrollTo(0, 0);
  }

  // ===================== SIDEBAR =====================

  function buildSidebar() {
    let html = `<div class="sidebar-group">
      <div class="sidebar-group-title">${t("navigation")}</div>
      <a class="sidebar-link ${activeView === 'all' ? 'active' : ''}" data-view="all">${t("allArtifacts")}<span class="link-count">${ARTIFACTS.length}</span></a>
    </div>`;

    PLATFORMS.forEach(p => {
      const cats = CATEGORIES.filter(c => p.categories.includes(c.id));
      const cnt = ARTIFACTS.filter(a => p.categories.includes(a.category)).length;
      html += `<div class="sidebar-group"><div class="sidebar-platform-label"><span class="platform-dot dot-${p.id}"></span>${p.name}</div>`;
      html += `<a class="sidebar-link ${activeView === 'platform-' + p.id ? 'active' : ''}" data-view="platform-${p.id}">${p.icon} All ${p.name}<span class="link-count">${cnt}</span></a>`;
      cats.forEach(c => {
        const n = ARTIFACTS.filter(a => a.category === c.id).length;
        html += `<a class="sidebar-link ${activeView === c.id ? 'active' : ''}" data-view="${c.id}">${c.icon} ${c.id}<span class="link-count">${n}</span></a>`;
      });
      html += `</div>`;
    });

    html += `<div class="sidebar-group"><div class="sidebar-platform-label"><span class="platform-dot"></span>MITRE ATT&CK</div>
      <a class="sidebar-link ${activeView === 'mitre' ? 'active' : ''}" data-view="mitre">${t("allTechniques")}<span class="link-count">${MITRE_TECHNIQUES.length}</span></a></div>`;

    html += `<div class="sidebar-group"><div class="sidebar-platform-label"><span class="platform-dot"></span>${t("playbooks")}</div>
      <a class="sidebar-link ${activeView === 'playbooks' ? 'active' : ''}" data-view="playbooks">${t("allPlaybooks")}<span class="link-count">${PLAYBOOKS.length}</span></a>`;
    PLAYBOOKS.forEach(pb => {
      html += `<a class="sidebar-link ${activeView === 'playbook-' + pb.id ? 'active' : ''}" data-view="playbook-${pb.id}">${pb.icon} ${esc(pb.name)}</a>`;
    });
    html += `</div>`;

    html += `<div class="sidebar-group"><div class="sidebar-platform-label"><span class="platform-dot"></span>${t("features")}</div>
      <a class="sidebar-link ${activeView === 'bookmarks' ? 'active' : ''}" data-view="bookmarks">${t("myBookmarks")}<span class="link-count">${bookmarks.length}</span></a>
      <a class="sidebar-link ${activeView === 'cheatsheet' ? 'active' : ''}" data-view="cheatsheet">${t("cheatsheet")}</a>
      <a class="sidebar-link ${activeView === 'correlations' ? 'active' : ''}" data-view="correlations">${t("correlations")}</a>
      <a class="sidebar-link ${activeView === 'guides' ? 'active' : ''}" data-view="guides">${t("allGuides")}</a>
      <a class="sidebar-link ${activeView === 'stats' ? 'active' : ''}" data-view="stats">${t("stats")}</a>
    </div>`;

    sidebar.innerHTML = html;
    sidebar.querySelectorAll(".sidebar-link").forEach(el => {
      el.addEventListener("click", (e) => { e.preventDefault(); navigate(el.dataset.view); });
    });
  }

  // ===================== RENDER ROUTER =====================

  function renderView() {
    const v = activeView;
    if (v === "mitre") renderMitreIndex();
    else if (v.startsWith("mitre-")) renderMitreDetail(v.replace("mitre-", ""));
    else if (v === "playbooks") renderPlaybooksList();
    else if (v.startsWith("playbook-")) renderPlaybookDetail(v.replace("playbook-", ""));
    else if (v === "bookmarks") renderBookmarks();
    else if (v === "cheatsheet") renderCheatsheet();
    else if (v === "correlations") renderCorrelations();
    else if (v === "guides") renderGuidesList();
    else if (v.startsWith("guide-")) renderGuideDetail(v.replace("guide-", ""));
    else if (v === "stats") renderStats();
    else renderCards();
  }

  // ===================== BADGE =====================

  function badgeClass() { return ""; }

  // ===================== CARDS =====================

  function getFiltered() {
    if (activeView === "all") return ARTIFACTS;
    if (activeView.startsWith("platform-")) {
      const p = PLATFORMS.find(x => x.id === activeView.replace("platform-", ""));
      return p ? ARTIFACTS.filter(a => p.categories.includes(a.category)) : [];
    }
    return ARTIFACTS.filter(a => a.category === activeView);
  }

  function platformBannerHtml(p, cnt) {
    return `<div class="platform-banner platform-${p.id}"><div class="platform-banner-icon">${p.icon}</div><div class="platform-banner-text"><h2>${p.name}</h2><p>${p.description}</p></div><span class="platform-banner-count">${cnt} ${t("artifacts")}</span></div>`;
  }

  function renderCards() {
    const filtered = getFiltered();
    if (!filtered.length) { mainContent.innerHTML = `<div class="no-results"><h3>No artifacts found</h3></div>`; return; }
    let html = "";
    if (activeView === "all") {
      PLATFORMS.forEach(p => {
        const pa = filtered.filter(a => p.categories.includes(a.category));
        if (!pa.length) return;
        html += platformBannerHtml(p, pa.length);
        CATEGORIES.filter(c => p.categories.includes(c.id)).forEach(cat => {
          const ca = pa.filter(a => a.category === cat.id);
          if (!ca.length) return;
          html += `<div class="section-header"><h2>${cat.icon} ${cat.id}</h2><p>${cat.description}</p></div><div class="artifact-grid">`;
          ca.forEach(a => { html += cardHtml(a); });
          html += `</div>`;
        });
      });
    } else if (activeView.startsWith("platform-")) {
      const p = PLATFORMS.find(x => x.id === activeView.replace("platform-", ""));
      if (p) {
        html += platformBannerHtml(p, filtered.length);
        CATEGORIES.filter(c => p.categories.includes(c.id)).forEach(cat => {
          const ca = filtered.filter(a => a.category === cat.id);
          if (!ca.length) return;
          html += `<div class="section-header"><h2>${cat.icon} ${cat.id}</h2><p>${cat.description}</p></div><div class="artifact-grid">`;
          ca.forEach(a => { html += cardHtml(a); });
          html += `</div>`;
        });
      }
    } else {
      const ci = CATEGORIES.find(c => c.id === activeView);
      if (ci) html += `<div class="section-header"><h2>${ci.icon} ${ci.id}</h2><p>${ci.description}</p></div>`;
      html += `<div class="artifact-grid">`;
      filtered.forEach(a => { html += cardHtml(a); });
      html += `</div>`;
    }
    mainContent.innerHTML = html;
    bindCardClicks();
  }

  function cardHtml(a) {
    const bm = isBookmarked(a.id);
    return `<div class="artifact-card" data-id="${a.id}">
      <div class="artifact-card-header"><h3>${esc(a.name)}</h3>
        <span class="bookmark-btn ${bm ? 'bookmarked' : ''}" data-bookmark="${a.id}" title="Bookmark">${bm ? "\u2605" : "\u2606"}</span>
        <span class="category-badge">${a.category}</span></div>
      <p>${esc(a.description)}</p>
      <div class="paths">${a.paths.slice(0, 1).map(p => `<span class="path-tag">${esc(p)}</span>`).join("")}</div></div>`;
  }

  function bindCardClicks() {
    mainContent.querySelectorAll(".artifact-card").forEach(el => {
      el.addEventListener("click", (e) => {
        if (e.target.classList.contains("bookmark-btn")) {
          e.stopPropagation();
          toggleBookmark(e.target.dataset.bookmark);
          renderView();
          return;
        }
        const a = ARTIFACTS.find(x => x.id === el.dataset.id);
        if (a) showDetail(a);
      });
    });
  }

  // ===================== MITRE =====================

  function renderMitreIndex() {
    let html = `<div class="section-header"><h2>MITRE ATT&CK ${t("techniques")}</h2><p>${MITRE_TECHNIQUES.length} ${t("techniques")} across ${ARTIFACTS.length} ${t("artifacts")}</p></div><div class="mitre-grid">`;
    MITRE_TECHNIQUES.forEach(t => {
      const c = MITRE_INDEX[t].length;
      html += `<a class="mitre-grid-item" data-technique="${t}"><span class="mitre-grid-id">${t}</span><span class="mitre-grid-count">${c}</span></a>`;
    });
    html += `</div>`;
    mainContent.innerHTML = html;
    mainContent.querySelectorAll(".mitre-grid-item").forEach(el => {
      el.addEventListener("click", (e) => { e.preventDefault(); navigate("mitre-" + el.dataset.technique); });
    });
  }

  function renderMitreDetail(tech) {
    const arts = MITRE_INDEX[tech] || [];
    let html = `<a class="back-link" data-view="mitre">&larr; ${t("backTo")} MITRE</a>`;
    html += `<div class="section-header"><h2>${tech}</h2><p>${arts.length} ${t("artifacts")} &mdash; <a href="https://attack.mitre.org/techniques/${tech.replace(".", "/")}" target="_blank" class="mitre-link">${t("viewOnMitre")}</a></p></div>`;
    html += `<div class="artifact-grid">`;
    arts.forEach(a => { html += cardHtml(a); });
    html += `</div>`;
    const rpb = PLAYBOOKS.filter(pb => pb.mitre.includes(tech));
    if (rpb.length) {
      html += `<div class="section-header"><h2>${t("relatedPlaybooks")}</h2></div><div class="playbook-grid">`;
      rpb.forEach(pb => { html += playbookCardHtml(pb); });
      html += `</div>`;
    }
    mainContent.innerHTML = html;
    bindCardClicks(); bindPlaybookClicks(); bindBackLinks();
  }

  // ===================== PLAYBOOKS =====================

  function renderPlaybooksList() {
    let html = `<div class="section-header"><h2>${t("playbooks")}</h2><p>${PLAYBOOKS.length} investigation playbooks</p></div><div class="playbook-grid">`;
    PLAYBOOKS.forEach(pb => { html += playbookCardHtml(pb); });
    html += `</div>`;
    mainContent.innerHTML = html;
    bindPlaybookClicks();
  }

  function playbookCardHtml(pb) {
    return `<div class="playbook-card" data-playbook="${pb.id}"><div class="playbook-card-header"><span class="playbook-icon">${pb.icon}</span><h3>${esc(pb.name)}</h3></div><p>${esc(pb.description)}</p><div class="playbook-meta"><span>${pb.steps.length} ${t("steps")}</span><span>${pb.mitre.length} ${t("techniques")}</span></div></div>`;
  }

  function bindPlaybookClicks() {
    mainContent.querySelectorAll(".playbook-card").forEach(el => {
      el.addEventListener("click", () => navigate("playbook-" + el.dataset.playbook));
    });
  }

  function renderPlaybookDetail(id) {
    const pb = PLAYBOOKS.find(p => p.id === id);
    if (!pb) { mainContent.innerHTML = `<div class="no-results"><h3>Not found</h3></div>`; return; }
    let html = `<a class="back-link" data-view="playbooks">&larr; ${t("backTo")} ${t("playbooks")}</a>`;
    html += `<div class="playbook-detail-header"><span class="playbook-detail-icon">${pb.icon}</span><div><h2>${esc(pb.name)}</h2><p>${esc(pb.description)}</p></div></div>`;
    html += `<div class="playbook-techniques"><span class="playbook-techniques-label">${t("mitreAttack")}:</span>`;
    pb.mitre.forEach(m => { html += `<a class="mitre-tag mitre-clickable" data-technique="${m}">${m}</a>`; });
    html += `</div><div class="export-bar"><button class="export-btn" data-export="playbook-md" data-id="${pb.id}">${t("exportMd")}</button></div>`;
    html += `<div class="playbook-steps">`;
    pb.steps.forEach((s, i) => {
      const sa = s.artifacts.map(aid => ARTIFACTS.find(a => a.id === aid)).filter(Boolean);
      html += `<div class="playbook-step"><div class="playbook-step-number">${i + 1}</div><div class="playbook-step-content"><h4>${esc(s.title)}</h4><p>${esc(s.description)}</p><div class="playbook-step-artifacts">`;
      sa.forEach(a => { html += `<span class="playbook-artifact-link" data-id="${a.id}">${esc(a.name)}</span>`; });
      html += `</div></div></div>`;
    });
    html += `</div>`;
    mainContent.innerHTML = html;
    mainContent.querySelectorAll(".playbook-artifact-link").forEach(el => {
      el.addEventListener("click", () => { const a = ARTIFACTS.find(x => x.id === el.dataset.id); if (a) showDetail(a); });
    });
    mainContent.querySelectorAll(".mitre-clickable").forEach(el => {
      el.addEventListener("click", (e) => { e.preventDefault(); navigate("mitre-" + el.dataset.technique); });
    });
    bindBackLinks();
    bindExportBtns();
  }

  // ===================== BOOKMARKS VIEW =====================

  function renderBookmarks() {
    const bm = bookmarks.map(id => ARTIFACTS.find(a => a.id === id)).filter(Boolean);
    let html = `<div class="section-header"><h2>${t("myBookmarks")}</h2><p>${bm.length} ${t("artifacts")}</p></div>`;
    if (!bm.length) { html += `<div class="no-results"><h3>${t("noBookmarks")}</h3></div>`; }
    else {
      html += `<div class="export-bar"><button class="export-btn" data-export="bookmarks-md">${t("exportMd")}</button><button class="export-btn" data-export="bookmarks-csv">${t("exportCsv")}</button></div>`;
      html += `<div class="artifact-grid">`;
      bm.forEach(a => { html += cardHtml(a); });
      html += `</div>`;
    }
    mainContent.innerHTML = html;
    bindCardClicks();
    bindExportBtns();
  }

  // ===================== CHEATSHEET =====================

  function renderCheatsheet() {
    let html = `<div class="section-header"><h2>${t("cheatsheet")}</h2><p>Compact reference — ${ARTIFACTS.length} ${t("artifacts")}</p></div>`;
    html += `<div class="export-bar"><button class="export-btn" data-export="cheatsheet-md">${t("exportMd")}</button><button class="export-btn" data-export="cheatsheet-csv">${t("exportCsv")}</button></div>`;
    html += `<div class="cheatsheet-table"><table><thead><tr><th>Artifact</th><th>Category</th><th>Path</th><th>Tools</th><th>MITRE</th></tr></thead><tbody>`;
    ARTIFACTS.forEach(a => {
      html += `<tr class="cheatsheet-row" data-id="${a.id}"><td class="cs-name">${esc(a.name)}</td><td>${a.category}</td><td class="cs-path">${esc(a.paths[0] || "")}</td><td class="cs-tools">${a.tools.slice(0, 2).map(t => esc(t)).join(", ")}</td><td class="cs-mitre">${a.mitre.join(", ")}</td></tr>`;
    });
    html += `</tbody></table></div>`;
    mainContent.innerHTML = html;
    mainContent.querySelectorAll(".cheatsheet-row").forEach(el => {
      el.addEventListener("click", () => { const a = ARTIFACTS.find(x => x.id === el.dataset.id); if (a) showDetail(a); });
    });
    bindExportBtns();
  }

  // ===================== CORRELATIONS =====================

  function renderCorrelations() {
    let html = `<div class="section-header"><h2>${t("artifactCorrelation")}</h2><p>${t("correlationDesc")}</p></div>`;
    CORRELATIONS.forEach(c => {
      const arts = c.artifacts.map(id => ARTIFACTS.find(a => a.id === id)).filter(Boolean);
      html += `<div class="correlation-group"><h3>${esc(c.name)}</h3><p>${esc(c.description)}</p><div class="correlation-artifacts">`;
      arts.forEach(a => {
        html += `<span class="playbook-artifact-link" data-id="${a.id}">${esc(a.name)}</span>`;
      });
      html += `</div></div>`;
    });
    mainContent.innerHTML = html;
    mainContent.querySelectorAll(".playbook-artifact-link").forEach(el => {
      el.addEventListener("click", () => { const a = ARTIFACTS.find(x => x.id === el.dataset.id); if (a) showDetail(a); });
    });
  }

  // ===================== GUIDES =====================

  function renderGuidesList() {
    let html = `<div class="section-header"><h2>${t("guides")}</h2><p>${t("guidesDesc")}</p></div><div class="playbook-grid">`;
    GUIDES.forEach(g => {
      html += `<div class="playbook-card" data-guide="${g.id}"><div class="playbook-card-header"><span class="playbook-icon">${g.icon}</span><h3>${esc(g.name)}</h3></div><p>${g.sections.length} sections</p></div>`;
    });
    html += `</div>`;
    mainContent.innerHTML = html;
    mainContent.querySelectorAll("[data-guide]").forEach(el => {
      el.addEventListener("click", () => navigate("guide-" + el.dataset.guide));
    });
  }

  function renderGuideDetail(id) {
    const g = GUIDES.find(x => x.id === id);
    if (!g) return;
    let html = `<a class="back-link" data-view="guides">&larr; ${t("backTo")} ${t("guides")}</a>`;
    html += `<div class="playbook-detail-header"><span class="playbook-detail-icon">${g.icon}</span><div><h2>${esc(g.name)}</h2></div></div>`;
    g.sections.forEach(s => {
      html += `<div class="guide-section"><h3>${esc(s.title)}</h3><p>${esc(s.content)}</p></div>`;
    });
    mainContent.innerHTML = html;
    bindBackLinks();
  }

  // ===================== STATS =====================

  function renderStats() {
    const platStats = PLATFORMS.map(p => ({ name: p.name, icon: p.icon, count: ARTIFACTS.filter(a => p.categories.includes(a.category)).length }));
    const catStats = CATEGORIES.map(c => ({ name: c.id, icon: c.icon, count: ARTIFACTS.filter(a => a.category === c.id).length }));
    const maxCat = Math.max(...catStats.map(c => c.count));
    const topMitre = MITRE_TECHNIQUES.map(t => ({ id: t, count: MITRE_INDEX[t].length })).sort((a, b) => b.count - a.count).slice(0, 15);
    const maxMitre = topMitre.length ? topMitre[0].count : 1;

    let html = `<div class="section-header"><h2>${t("statsTitle")}</h2><p>${ARTIFACTS.length} ${t("artifacts")}, ${PLAYBOOKS.length} playbooks, ${MITRE_TECHNIQUES.length} MITRE ${t("techniques")}</p></div>`;

    html += `<div class="stats-grid">`;
    platStats.forEach(p => {
      html += `<div class="stat-card"><div class="stat-value">${p.count}</div><div class="stat-label">${p.icon} ${p.name}</div></div>`;
    });
    html += `<div class="stat-card"><div class="stat-value">${PLAYBOOKS.length}</div><div class="stat-label">Playbooks</div></div>`;
    html += `<div class="stat-card"><div class="stat-value">${MITRE_TECHNIQUES.length}</div><div class="stat-label">MITRE Techniques</div></div>`;
    html += `<div class="stat-card"><div class="stat-value">${GUIDES.length}</div><div class="stat-label">${t("guides")}</div></div>`;
    html += `</div>`;

    html += `<div class="section-header"><h2>Artifacts by Category</h2></div><div class="stats-bars">`;
    catStats.forEach(c => {
      const pct = Math.round((c.count / maxCat) * 100);
      html += `<div class="stat-bar-row"><span class="stat-bar-label">${c.icon} ${c.name}</span><div class="stat-bar-track"><div class="stat-bar-fill" style="width:${pct}%"></div></div><span class="stat-bar-value">${c.count}</span></div>`;
    });
    html += `</div>`;

    html += `<div class="section-header"><h2>Top MITRE Techniques</h2></div><div class="stats-bars">`;
    topMitre.forEach(m => {
      const pct = Math.round((m.count / maxMitre) * 100);
      html += `<div class="stat-bar-row"><span class="stat-bar-label">${m.id}</span><div class="stat-bar-track"><div class="stat-bar-fill" style="width:${pct}%"></div></div><span class="stat-bar-value">${m.count}</span></div>`;
    });
    html += `</div>`;
    mainContent.innerHTML = html;
  }

  // ===================== EXPORT =====================

  function bindExportBtns() {
    mainContent.querySelectorAll(".export-btn").forEach(el => {
      el.addEventListener("click", () => {
        const type = el.dataset.export;
        if (type === "cheatsheet-md") exportCheatsheetMd();
        else if (type === "cheatsheet-csv") exportCheatsheetCsv();
        else if (type === "bookmarks-md") exportBookmarksMd();
        else if (type === "bookmarks-csv") exportBookmarksCsv();
        else if (type === "playbook-md") exportPlaybookMd(el.dataset.id);
      });
    });
  }

  function downloadFile(name, content, mime) {
    const blob = new Blob([content], { type: mime });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function exportCheatsheetMd() {
    let md = "# ForensicRef Cheatsheet\n\n| Artifact | Category | Path | Tools | MITRE |\n|---|---|---|---|---|\n";
    ARTIFACTS.forEach(a => {
      md += `| ${a.name} | ${a.category} | \`${a.paths[0] || ""}\` | ${a.tools.slice(0, 2).join(", ")} | ${a.mitre.join(", ")} |\n`;
    });
    downloadFile("forensicref-cheatsheet.md", md, "text/markdown");
  }

  function exportCheatsheetCsv() {
    let csv = "Name,Category,Path,Tools,MITRE\n";
    ARTIFACTS.forEach(a => {
      csv += `"${a.name}","${a.category}","${a.paths[0] || ""}","${a.tools.join("; ")}","${a.mitre.join("; ")}"\n`;
    });
    downloadFile("forensicref-cheatsheet.csv", csv, "text/csv");
  }

  function exportBookmarksMd() {
    const bm = bookmarks.map(id => ARTIFACTS.find(a => a.id === id)).filter(Boolean);
    let md = "# My ForensicRef Bookmarks\n\n";
    bm.forEach(a => {
      md += `## ${a.name}\n- **Category:** ${a.category}\n- **Path:** \`${a.paths[0] || ""}\`\n- **Tools:** ${a.tools.join(", ")}\n- **MITRE:** ${a.mitre.join(", ")}\n- **Description:** ${a.description}\n\n`;
    });
    downloadFile("forensicref-bookmarks.md", md, "text/markdown");
  }

  function exportBookmarksCsv() {
    const bm = bookmarks.map(id => ARTIFACTS.find(a => a.id === id)).filter(Boolean);
    let csv = "Name,Category,Path,Tools,MITRE,Description\n";
    bm.forEach(a => {
      csv += `"${a.name}","${a.category}","${a.paths[0] || ""}","${a.tools.join("; ")}","${a.mitre.join("; ")}","${a.description.replace(/"/g, '""')}"\n`;
    });
    downloadFile("forensicref-bookmarks.csv", csv, "text/csv");
  }

  function exportPlaybookMd(id) {
    const pb = PLAYBOOKS.find(p => p.id === id);
    if (!pb) return;
    let md = `# ${pb.name}\n\n${pb.description}\n\n**MITRE:** ${pb.mitre.join(", ")}\n\n`;
    pb.steps.forEach((s, i) => {
      const names = s.artifacts.map(aid => { const a = ARTIFACTS.find(x => x.id === aid); return a ? a.name : aid; });
      md += `## Step ${i + 1}: ${s.title}\n\n${s.description}\n\n**Artifacts:** ${names.join(", ")}\n\n`;
    });
    downloadFile(`playbook-${pb.id}.md`, md, "text/markdown");
  }

  // ===================== DETAIL VIEW =====================

  function showDetail(a) {
    const collKeys = Object.keys(a.collection).filter(k => a.collection[k] && !a.collection[k].startsWith("N/A"));
    const platform = getPlatformForCategory(a.category);
    const platLabel = platform ? `<span class="detail-platform-tag">${platform.icon} ${platform.name}</span>` : "";
    const bm = isBookmarked(a.id);

    detailPanel.innerHTML = `
      <div class="detail-header">
        <h2>${esc(a.name)} <span class="category-badge">${a.category}</span> ${platLabel}</h2>
        <div class="detail-actions">
          <button class="bookmark-btn-detail ${bm ? 'bookmarked' : ''}" data-bookmark="${a.id}" title="Bookmark">${bm ? "\u2605" : "\u2606"}</button>
          <button class="detail-close" id="detail-close">&times;</button>
        </div>
      </div>
      <div class="detail-body">
        <div class="detail-section"><h4>${t("description")}</h4><p>${esc(a.description)}</p></div>
        <div class="detail-section"><h4>${t("location")}</h4><div class="detail-paths">${a.paths.map(p => `<div class="detail-path">${esc(p)}</div>`).join("")}</div></div>
        <div class="detail-section"><h4>${t("format")}</h4><p>${esc(a.format)}</p></div>
        <div class="detail-section"><h4>${t("parsingTools")}</h4><div class="detail-tools">${a.tools.map(t => `<span class="detail-tool">${esc(t)}</span>`).join("")}</div></div>
        <div class="detail-section"><h4>${t("evidenceAvailable")}</h4><ul>${a.evidence.map(e => `<li>${esc(e)}</li>`).join("")}</ul></div>
        ${collKeys.length ? `<div class="detail-section"><h4>${t("collectionCommands")}</h4>
          <div class="code-block"><div class="code-tabs">${collKeys.map((k, i) => `<button class="code-tab ${i === 0 ? 'active' : ''}" data-tab="${k}">${k.toUpperCase()}</button>`).join("")}</div>
          ${collKeys.map((k, i) => `<div class="code-content ${i === 0 ? 'active' : ''}" data-tab="${k}">${esc(a.collection[k])}</div>`).join("")}</div></div>` : ""}
        <div class="detail-section"><h4>${t("mitreAttack")}</h4><div class="mitre-tags">${a.mitre.map(m => `<a class="mitre-tag mitre-clickable" data-technique="${m}">${m}</a>`).join("")}</div></div>
        <div class="detail-section"><h4>${t("investigationQuestions")}</h4><ul class="questions-list">${a.questions.map(q => `<li>${esc(q)}</li>`).join("")}</ul></div>
        ${a.notes ? `<div class="detail-section"><h4>${t("notes")}</h4><div class="note-box">${esc(a.notes)}</div></div>` : ""}
      </div>`;

    overlay.classList.add("active");
    document.body.style.overflow = "hidden";

    document.getElementById("detail-close").addEventListener("click", closeDetail);

    detailPanel.querySelector(".bookmark-btn-detail").addEventListener("click", function () {
      toggleBookmark(this.dataset.bookmark);
      this.classList.toggle("bookmarked");
      this.textContent = isBookmarked(this.dataset.bookmark) ? "\u2605" : "\u2606";
    });

    detailPanel.querySelectorAll(".code-tab").forEach(tab => {
      tab.addEventListener("click", () => {
        detailPanel.querySelectorAll(".code-tab").forEach(t => t.classList.remove("active"));
        detailPanel.querySelectorAll(".code-content").forEach(c => c.classList.remove("active"));
        tab.classList.add("active");
        detailPanel.querySelector(`.code-content[data-tab="${tab.dataset.tab}"]`).classList.add("active");
      });
    });

    detailPanel.querySelectorAll(".mitre-clickable").forEach(el => {
      el.addEventListener("click", (e) => { e.preventDefault(); closeDetail(); navigate("mitre-" + el.dataset.technique); });
    });
  }

  function closeDetail() { overlay.classList.remove("active"); document.body.style.overflow = ""; }
  overlay.addEventListener("click", (e) => { if (e.target === overlay) closeDetail(); });

  // ===================== UTILS =====================

  function bindBackLinks() {
    mainContent.querySelectorAll(".back-link").forEach(el => {
      el.addEventListener("click", (e) => { e.preventDefault(); navigate(el.dataset.view); });
    });
  }

  function esc(str) { const d = document.createElement("div"); d.textContent = str; return d.innerHTML; }

  // ===================== LANG TOGGLE =====================

  const langBtn = document.getElementById("lang-toggle");
  if (langBtn) {
    langBtn.textContent = currentLang === "en" ? "FR" : "EN";
    langBtn.addEventListener("click", () => {
      currentLang = currentLang === "en" ? "fr" : "en";
      localStorage.setItem("fr-lang", currentLang);
      langBtn.textContent = currentLang === "en" ? "FR" : "EN";
      buildSidebar();
      renderView();
    });
  }

  // ===================== INIT =====================

  buildSidebar();
  renderView();
});
