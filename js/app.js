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

  // "all" | category name | "platform-xxx" | "mitre" | "mitre-Txxxx" | "playbooks" | "playbook-xxx"
  let activeView = "all";

  // ===================== PLATFORM DEFINITIONS =====================

  const PLATFORMS = [
    {
      id: "windows",
      name: "Windows",
      icon: "\uD83E\uDE9F",
      categories: ["Execution", "File System", "Registry", "Event Logs", "Network", "User Activity", "Persistence"],
      description: "Registry, NTFS, event logs, persistence mechanisms",
    },
    {
      id: "linux",
      name: "Linux",
      icon: "\uD83D\uDC27",
      categories: ["Linux"],
      description: "System logs, authentication, cron, persistence",
    },
    {
      id: "macos",
      name: "macOS",
      icon: "\uD83C\uDF4E",
      categories: ["macOS"],
      description: "Unified Log, plist, FSEvents, TCC, Quarantine",
    }
  ];

  function getPlatformForCategory(catId) {
    return PLATFORMS.find(p => p.categories.includes(catId));
  }

  // ===================== MITRE INDEX =====================

  function buildMitreIndex() {
    const index = {};
    ARTIFACTS.forEach(a => {
      a.mitre.forEach(t => {
        if (!index[t]) index[t] = [];
        index[t].push(a);
      });
    });
    return index;
  }

  const MITRE_INDEX = buildMitreIndex();
  const MITRE_TECHNIQUES = Object.keys(MITRE_INDEX).sort();

  // ===================== THEME TOGGLE =====================

  const themeToggle = document.getElementById("theme-toggle");
  const saved = localStorage.getItem("vp-theme");
  if (saved) document.documentElement.setAttribute("data-theme", saved);

  themeToggle.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme");
    const next = current === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("vp-theme", next);
  });

  // ===================== SEARCH MODAL =====================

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

  searchOverlay.addEventListener("click", (e) => {
    if (e.target === searchOverlay) closeSearch();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !searchOverlay.classList.contains("active") &&
        document.activeElement.tagName !== "INPUT") {
      e.preventDefault();
      openSearch();
    }
    if (e.key === "Escape") {
      if (searchOverlay.classList.contains("active")) closeSearch();
      else closeDetail();
    }
    if ((e.ctrlKey || e.metaKey) && e.key === "k") {
      e.preventDefault();
      openSearch();
    }
  });

  searchInput.addEventListener("input", () => {
    renderSearchResults(searchInput.value.trim());
  });

  function renderSearchResults(q) {
    if (!q) {
      searchResults.innerHTML = `<div class="search-no-results">Type to search artifacts, paths, tools, MITRE techniques...</div>`;
      return;
    }

    const ql = q.toLowerCase();
    const matches = ARTIFACTS.filter(a =>
      a.name.toLowerCase().includes(ql) ||
      a.description.toLowerCase().includes(ql) ||
      a.category.toLowerCase().includes(ql) ||
      a.paths.some(p => p.toLowerCase().includes(ql)) ||
      a.tools.some(t => t.toLowerCase().includes(ql)) ||
      a.evidence.some(e => e.toLowerCase().includes(ql)) ||
      a.questions.some(qu => qu.toLowerCase().includes(ql)) ||
      a.mitre.some(m => m.toLowerCase().includes(ql))
    );

    // Also search playbooks
    const pbMatches = PLAYBOOKS.filter(pb =>
      pb.name.toLowerCase().includes(ql) ||
      pb.description.toLowerCase().includes(ql) ||
      pb.mitre.some(m => m.toLowerCase().includes(ql))
    );

    if (matches.length === 0 && pbMatches.length === 0) {
      searchResults.innerHTML = `<div class="search-no-results">No results for "${escHtml(q)}"</div>`;
      return;
    }

    let html = "";

    pbMatches.forEach(pb => {
      html += `<div class="search-result-item" data-playbook="${pb.id}">
        <span class="sr-cat">PLAYBOOK</span>
        <span class="sr-name">${pb.icon} ${escHtml(pb.name)}</span>
      </div>`;
    });

    matches.forEach(a => {
      const plat = getPlatformForCategory(a.category);
      const platIcon = plat ? plat.icon + " " : "";
      html += `<div class="search-result-item" data-id="${a.id}">
        <span class="sr-cat">${platIcon}${a.category}</span>
        <span class="sr-name">${escHtml(a.name)}</span>
      </div>`;
    });

    searchResults.innerHTML = html;

    searchResults.querySelectorAll(".search-result-item").forEach(el => {
      el.addEventListener("click", () => {
        if (el.dataset.playbook) {
          closeSearch();
          activeView = "playbook-" + el.dataset.playbook;
          homeHero.style.display = "none";
          buildSidebar();
          renderView();
          window.scrollTo(0, 0);
        } else {
          const artifact = ARTIFACTS.find(a => a.id === el.dataset.id);
          if (artifact) {
            closeSearch();
            showDetail(artifact);
          }
        }
      });
    });
  }

  // ===================== SIDEBAR =====================

  function buildSidebar() {
    let html = `<div class="sidebar-group">
      <div class="sidebar-group-title">Navigation</div>
      <a class="sidebar-link ${activeView === 'all' ? 'active' : ''}" data-view="all">
        All Artifacts
        <span class="link-count">${ARTIFACTS.length}</span>
      </a>
    </div>`;

    // Platforms & categories
    PLATFORMS.forEach(platform => {
      const platformCats = CATEGORIES.filter(c => platform.categories.includes(c.id));
      const platformCount = ARTIFACTS.filter(a => platform.categories.includes(a.category)).length;

      html += `<div class="sidebar-group">`;
      html += `<div class="sidebar-platform-label">
        <span class="platform-dot dot-${platform.id}"></span>
        ${platform.name}
      </div>`;

      html += `<a class="sidebar-link ${activeView === 'platform-' + platform.id ? 'active' : ''}" data-view="platform-${platform.id}">
        ${platform.icon} All ${platform.name}
        <span class="link-count">${platformCount}</span>
      </a>`;

      platformCats.forEach(cat => {
        const count = ARTIFACTS.filter(a => a.category === cat.id).length;
        html += `<a class="sidebar-link ${activeView === cat.id ? 'active' : ''}" data-view="${cat.id}">
          ${cat.icon} ${cat.id}
          <span class="link-count">${count}</span>
        </a>`;
      });

      html += `</div>`;
    });

    // MITRE ATT&CK section
    html += `<div class="sidebar-group">
      <div class="sidebar-platform-label">
        <span class="platform-dot"></span>
        MITRE ATT&CK
      </div>
      <a class="sidebar-link ${activeView === 'mitre' ? 'active' : ''}" data-view="mitre">
        All Techniques
        <span class="link-count">${MITRE_TECHNIQUES.length}</span>
      </a>
    </div>`;

    // Playbooks section
    html += `<div class="sidebar-group">
      <div class="sidebar-platform-label">
        <span class="platform-dot"></span>
        Playbooks
      </div>
      <a class="sidebar-link ${activeView === 'playbooks' ? 'active' : ''}" data-view="playbooks">
        All Playbooks
        <span class="link-count">${PLAYBOOKS.length}</span>
      </a>`;

    PLAYBOOKS.forEach(pb => {
      html += `<a class="sidebar-link ${activeView === 'playbook-' + pb.id ? 'active' : ''}" data-view="playbook-${pb.id}">
        ${pb.icon} ${escHtml(pb.name)}
      </a>`;
    });

    html += `</div>`;

    sidebar.innerHTML = html;

    sidebar.querySelectorAll(".sidebar-link").forEach(el => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        activeView = el.dataset.view;
        homeHero.style.display = "none";
        buildSidebar();
        renderView();
        window.scrollTo(0, 0);
      });
    });
  }

  // ===================== BADGE CLASS =====================

  function badgeClass(cat) {
    const map = {
      "Execution": "badge-execution",
      "File System": "badge-filesystem",
      "Registry": "badge-registry",
      "Event Logs": "badge-eventlogs",
      "Network": "badge-network",
      "User Activity": "badge-useractivity",
      "Persistence": "badge-persistence",
      "Linux": "badge-linux",
      "macOS": "badge-macos"
    };
    return map[cat] || "";
  }

  // ===================== MAIN RENDER ROUTER =====================

  function renderView() {
    if (activeView === "mitre") {
      renderMitreIndex();
    } else if (activeView.startsWith("mitre-")) {
      renderMitreDetail(activeView.replace("mitre-", ""));
    } else if (activeView === "playbooks") {
      renderPlaybooksList();
    } else if (activeView.startsWith("playbook-")) {
      renderPlaybookDetail(activeView.replace("playbook-", ""));
    } else {
      renderCards();
    }
  }

  // ===================== RENDER ARTIFACT CARDS =====================

  function getFiltered() {
    if (activeView === "all") return ARTIFACTS;

    if (activeView.startsWith("platform-")) {
      const platId = activeView.replace("platform-", "");
      const platform = PLATFORMS.find(p => p.id === platId);
      if (platform) return ARTIFACTS.filter(a => platform.categories.includes(a.category));
    }

    return ARTIFACTS.filter(a => a.category === activeView);
  }

  function platformBannerHtml(platform, count) {
    return `
      <div class="platform-banner platform-${platform.id}">
        <div class="platform-banner-icon">${platform.icon}</div>
        <div class="platform-banner-text">
          <h2>${platform.name}</h2>
          <p>${platform.description}</p>
        </div>
        <span class="platform-banner-count">${count} artifacts</span>
      </div>`;
  }

  function renderCards() {
    const filtered = getFiltered();

    if (filtered.length === 0) {
      mainContent.innerHTML = `<div class="no-results"><h3>No artifacts found</h3></div>`;
      return;
    }

    let html = "";

    if (activeView === "all") {
      PLATFORMS.forEach(platform => {
        const platformArtifacts = filtered.filter(a => platform.categories.includes(a.category));
        if (platformArtifacts.length === 0) return;

        html += platformBannerHtml(platform, platformArtifacts.length);

        const platformCats = CATEGORIES.filter(c => platform.categories.includes(c.id));
        platformCats.forEach(cat => {
          const catArtifacts = platformArtifacts.filter(a => a.category === cat.id);
          if (catArtifacts.length === 0) return;
          html += `<div class="section-header"><h2>${cat.icon} ${cat.id}</h2><p>${cat.description}</p></div>`;
          html += `<div class="artifact-grid">`;
          catArtifacts.forEach(a => { html += cardHtml(a); });
          html += `</div>`;
        });
      });

    } else if (activeView.startsWith("platform-")) {
      const platId = activeView.replace("platform-", "");
      const platform = PLATFORMS.find(p => p.id === platId);
      if (platform) {
        html += platformBannerHtml(platform, filtered.length);
        const platformCats = CATEGORIES.filter(c => platform.categories.includes(c.id));
        platformCats.forEach(cat => {
          const catArtifacts = filtered.filter(a => a.category === cat.id);
          if (catArtifacts.length === 0) return;
          html += `<div class="section-header"><h2>${cat.icon} ${cat.id}</h2><p>${cat.description}</p></div>`;
          html += `<div class="artifact-grid">`;
          catArtifacts.forEach(a => { html += cardHtml(a); });
          html += `</div>`;
        });
      }

    } else {
      const catInfo = CATEGORIES.find(c => c.id === activeView);
      if (catInfo) {
        html += `<div class="section-header"><h2>${catInfo.icon} ${catInfo.id}</h2><p>${catInfo.description}</p></div>`;
      }
      html += `<div class="artifact-grid">`;
      filtered.forEach(a => { html += cardHtml(a); });
      html += `</div>`;
    }

    mainContent.innerHTML = html;
    bindCardClicks();
  }

  function cardHtml(a) {
    return `
      <div class="artifact-card" data-id="${a.id}">
        <div class="artifact-card-header">
          <h3>${escHtml(a.name)}</h3>
          <span class="category-badge ${badgeClass(a.category)}">${a.category}</span>
        </div>
        <p>${escHtml(a.description)}</p>
        <div class="paths">
          ${a.paths.slice(0, 1).map(p => `<span class="path-tag">${escHtml(p)}</span>`).join("")}
        </div>
      </div>`;
  }

  function bindCardClicks() {
    mainContent.querySelectorAll(".artifact-card").forEach(el => {
      el.addEventListener("click", () => {
        const artifact = ARTIFACTS.find(a => a.id === el.dataset.id);
        if (artifact) showDetail(artifact);
      });
    });
  }

  // ===================== MITRE INDEX VIEW =====================

  function renderMitreIndex() {
    let html = `<div class="section-header">
      <h2>MITRE ATT&CK Techniques</h2>
      <p>${MITRE_TECHNIQUES.length} techniques referenced across ${ARTIFACTS.length} artifacts</p>
    </div>`;

    html += `<div class="mitre-grid">`;
    MITRE_TECHNIQUES.forEach(t => {
      const count = MITRE_INDEX[t].length;
      html += `<a class="mitre-grid-item" data-technique="${t}">
        <span class="mitre-grid-id">${t}</span>
        <span class="mitre-grid-count">${count} artifact${count > 1 ? "s" : ""}</span>
      </a>`;
    });
    html += `</div>`;

    mainContent.innerHTML = html;

    mainContent.querySelectorAll(".mitre-grid-item").forEach(el => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        activeView = "mitre-" + el.dataset.technique;
        homeHero.style.display = "none";
        buildSidebar();
        renderView();
        window.scrollTo(0, 0);
      });
    });
  }

  function renderMitreDetail(technique) {
    const artifacts = MITRE_INDEX[technique] || [];

    let html = `<div class="section-header">
      <h2>${technique}</h2>
      <p>${artifacts.length} artifact${artifacts.length > 1 ? "s" : ""} associated with this technique
        &mdash; <a href="https://attack.mitre.org/techniques/${technique.replace(".", "/")}" target="_blank" class="mitre-link">View on MITRE ATT&CK</a></p>
    </div>`;

    html += `<a class="back-link" data-view="mitre">&larr; Back to all techniques</a>`;

    html += `<div class="artifact-grid">`;
    artifacts.forEach(a => { html += cardHtml(a); });
    html += `</div>`;

    // Related playbooks
    const relatedPb = PLAYBOOKS.filter(pb => pb.mitre.includes(technique));
    if (relatedPb.length > 0) {
      html += `<div class="section-header" style="margin-top:24px"><h2>Related Playbooks</h2></div>`;
      html += `<div class="playbook-grid">`;
      relatedPb.forEach(pb => { html += playbookCardHtml(pb); });
      html += `</div>`;
    }

    mainContent.innerHTML = html;
    bindCardClicks();
    bindPlaybookClicks();
    bindBackLinks();
  }

  // ===================== PLAYBOOKS VIEW =====================

  function renderPlaybooksList() {
    let html = `<div class="section-header">
      <h2>Investigation Playbooks</h2>
      <p>${PLAYBOOKS.length} playbooks for common incident response scenarios</p>
    </div>`;

    html += `<div class="playbook-grid">`;
    PLAYBOOKS.forEach(pb => { html += playbookCardHtml(pb); });
    html += `</div>`;

    mainContent.innerHTML = html;
    bindPlaybookClicks();
  }

  function playbookCardHtml(pb) {
    return `
      <div class="playbook-card" data-playbook="${pb.id}">
        <div class="playbook-card-header">
          <span class="playbook-icon">${pb.icon}</span>
          <h3>${escHtml(pb.name)}</h3>
        </div>
        <p>${escHtml(pb.description)}</p>
        <div class="playbook-meta">
          <span>${pb.steps.length} steps</span>
          <span>${pb.mitre.length} techniques</span>
        </div>
      </div>`;
  }

  function bindPlaybookClicks() {
    mainContent.querySelectorAll(".playbook-card").forEach(el => {
      el.addEventListener("click", () => {
        activeView = "playbook-" + el.dataset.playbook;
        homeHero.style.display = "none";
        buildSidebar();
        renderView();
        window.scrollTo(0, 0);
      });
    });
  }

  function renderPlaybookDetail(id) {
    const pb = PLAYBOOKS.find(p => p.id === id);
    if (!pb) {
      mainContent.innerHTML = `<div class="no-results"><h3>Playbook not found</h3></div>`;
      return;
    }

    let html = `<a class="back-link" data-view="playbooks">&larr; Back to playbooks</a>`;

    html += `<div class="playbook-detail-header">
      <span class="playbook-detail-icon">${pb.icon}</span>
      <div>
        <h2>${escHtml(pb.name)}</h2>
        <p>${escHtml(pb.description)}</p>
      </div>
    </div>`;

    // MITRE techniques for this playbook
    html += `<div class="playbook-techniques">
      <span class="playbook-techniques-label">MITRE ATT&CK:</span>
      ${pb.mitre.map(m => `<a class="mitre-tag mitre-clickable" data-technique="${m}">${m}</a>`).join("")}
    </div>`;

    // Steps
    html += `<div class="playbook-steps">`;
    pb.steps.forEach((step, i) => {
      const stepArtifacts = step.artifacts
        .map(aid => ARTIFACTS.find(a => a.id === aid))
        .filter(Boolean);

      html += `<div class="playbook-step">
        <div class="playbook-step-number">${i + 1}</div>
        <div class="playbook-step-content">
          <h4>${escHtml(step.title)}</h4>
          <p>${escHtml(step.description)}</p>
          <div class="playbook-step-artifacts">
            ${stepArtifacts.map(a => `<span class="playbook-artifact-link" data-id="${a.id}">${escHtml(a.name)}</span>`).join("")}
          </div>
        </div>
      </div>`;
    });
    html += `</div>`;

    mainContent.innerHTML = html;

    // Bind artifact links
    mainContent.querySelectorAll(".playbook-artifact-link").forEach(el => {
      el.addEventListener("click", () => {
        const artifact = ARTIFACTS.find(a => a.id === el.dataset.id);
        if (artifact) showDetail(artifact);
      });
    });

    // Bind MITRE technique clicks
    mainContent.querySelectorAll(".mitre-clickable").forEach(el => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        activeView = "mitre-" + el.dataset.technique;
        homeHero.style.display = "none";
        buildSidebar();
        renderView();
        window.scrollTo(0, 0);
      });
    });

    bindBackLinks();
  }

  function bindBackLinks() {
    mainContent.querySelectorAll(".back-link").forEach(el => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        activeView = el.dataset.view;
        homeHero.style.display = "none";
        buildSidebar();
        renderView();
        window.scrollTo(0, 0);
      });
    });
  }

  // ===================== DETAIL VIEW =====================

  function showDetail(a) {
    const collKeys = Object.keys(a.collection);
    const platform = getPlatformForCategory(a.category);
    const platLabel = platform ? `<span class="detail-platform-tag platform-tag-${platform.id}">${platform.icon} ${platform.name}</span>` : "";

    detailPanel.innerHTML = `
      <div class="detail-header">
        <h2>${escHtml(a.name)} <span class="category-badge ${badgeClass(a.category)}">${a.category}</span> ${platLabel}</h2>
        <button class="detail-close" id="detail-close">&times;</button>
      </div>
      <div class="detail-body">

        <div class="detail-section">
          <h4>Description</h4>
          <p>${escHtml(a.description)}</p>
        </div>

        <div class="detail-section">
          <h4>Location</h4>
          <div class="detail-paths">
            ${a.paths.map(p => `<div class="detail-path">${escHtml(p)}</div>`).join("")}
          </div>
        </div>

        <div class="detail-section">
          <h4>Format</h4>
          <p>${escHtml(a.format)}</p>
        </div>

        <div class="detail-section">
          <h4>Parsing Tools</h4>
          <div class="detail-tools">
            ${a.tools.map(t => `<span class="detail-tool">${escHtml(t)}</span>`).join("")}
          </div>
        </div>

        <div class="detail-section">
          <h4>Evidence Available</h4>
          <ul>
            ${a.evidence.map(e => `<li>${escHtml(e)}</li>`).join("")}
          </ul>
        </div>

        <div class="detail-section">
          <h4>Collection Commands</h4>
          <div class="code-block">
            <div class="code-tabs">
              ${collKeys.map((k, i) => `<button class="code-tab ${i === 0 ? 'active' : ''}" data-tab="${k}">${k.toUpperCase()}</button>`).join("")}
            </div>
            ${collKeys.map((k, i) => `<div class="code-content ${i === 0 ? 'active' : ''}" data-tab="${k}">${escHtml(a.collection[k])}</div>`).join("")}
          </div>
        </div>

        <div class="detail-section">
          <h4>MITRE ATT&CK</h4>
          <div class="mitre-tags">
            ${a.mitre.map(m => `<a class="mitre-tag mitre-clickable" data-technique="${m}">${m}</a>`).join("")}
          </div>
        </div>

        <div class="detail-section">
          <h4>Investigation Questions</h4>
          <ul class="questions-list">
            ${a.questions.map(q => `<li>${escHtml(q)}</li>`).join("")}
          </ul>
        </div>

        ${a.notes ? `<div class="detail-section">
          <h4>Notes</h4>
          <div class="note-box">${escHtml(a.notes)}</div>
        </div>` : ""}
      </div>`;

    overlay.classList.add("active");
    document.body.style.overflow = "hidden";

    document.getElementById("detail-close").addEventListener("click", closeDetail);

    detailPanel.querySelectorAll(".code-tab").forEach(tab => {
      tab.addEventListener("click", () => {
        detailPanel.querySelectorAll(".code-tab").forEach(t => t.classList.remove("active"));
        detailPanel.querySelectorAll(".code-content").forEach(c => c.classList.remove("active"));
        tab.classList.add("active");
        detailPanel.querySelector(`.code-content[data-tab="${tab.dataset.tab}"]`).classList.add("active");
      });
    });

    // MITRE clicks in detail view
    detailPanel.querySelectorAll(".mitre-clickable").forEach(el => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        closeDetail();
        activeView = "mitre-" + el.dataset.technique;
        homeHero.style.display = "none";
        buildSidebar();
        renderView();
        window.scrollTo(0, 0);
      });
    });
  }

  function closeDetail() {
    overlay.classList.remove("active");
    document.body.style.overflow = "";
  }

  overlay.addEventListener("click", (e) => {
    if (e.target === overlay) closeDetail();
  });

  // ===================== UTILS =====================

  function escHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  // ===================== INIT =====================

  buildSidebar();
  renderView();
});
