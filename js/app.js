document.addEventListener("DOMContentLoaded", () => {
  const sidebar     = document.getElementById("sidebar");
  const mainContent = document.getElementById("main-content");
  const homeHero    = document.getElementById("home-hero");
  const overlay     = document.getElementById("detail-overlay");
  const detailPanel = document.getElementById("detail-panel");

  // Search elements
  const searchOverlay = document.getElementById("search-overlay");
  const searchInput   = document.getElementById("search-input");
  const searchResults = document.getElementById("search-results");
  const navSearchBtn  = document.getElementById("nav-search-btn");

  let activeCategory = "all";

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
    // Ctrl+K or Cmd+K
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
      searchResults.innerHTML = `<div class="search-no-results">Type to search artifacts, paths, tools...</div>`;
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

    if (matches.length === 0) {
      searchResults.innerHTML = `<div class="search-no-results">No results for "${escHtml(q)}"</div>`;
      return;
    }

    searchResults.innerHTML = matches.map(a => `
      <div class="search-result-item" data-id="${a.id}">
        <span class="sr-cat">${a.category}</span>
        <span class="sr-name">${escHtml(a.name)}</span>
      </div>
    `).join("");

    searchResults.querySelectorAll(".search-result-item").forEach(el => {
      el.addEventListener("click", () => {
        const artifact = ARTIFACTS.find(a => a.id === el.dataset.id);
        if (artifact) {
          closeSearch();
          showDetail(artifact);
        }
      });
    });
  }

  // ===================== SIDEBAR =====================

  function buildSidebar() {
    let html = `<div class="sidebar-group">
      <div class="sidebar-group-title">Navigation</div>
      <a class="sidebar-link ${activeCategory === 'all' ? 'active' : ''}" data-cat="all">
        All Artifacts
        <span class="link-count">${ARTIFACTS.length}</span>
      </a>
    </div>`;

    html += `<div class="sidebar-group">
      <div class="sidebar-group-title">Categories</div>`;

    CATEGORIES.forEach(cat => {
      const count = ARTIFACTS.filter(a => a.category === cat.id).length;
      html += `<a class="sidebar-link ${activeCategory === cat.id ? 'active' : ''}" data-cat="${cat.id}">
        ${cat.icon} ${cat.id}
        <span class="link-count">${count}</span>
      </a>`;
    });

    html += `</div>`;
    sidebar.innerHTML = html;

    sidebar.querySelectorAll(".sidebar-link").forEach(el => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        activeCategory = el.dataset.cat;
        homeHero.style.display = "none";
        buildSidebar();
        renderCards();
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

  // ===================== RENDER CARDS =====================

  function getFiltered() {
    return ARTIFACTS.filter(a =>
      activeCategory === "all" || a.category === activeCategory
    );
  }

  function renderCards() {
    const filtered = getFiltered();

    if (filtered.length === 0) {
      mainContent.innerHTML = `<div class="no-results"><h3>No artifacts found</h3></div>`;
      return;
    }

    let html = "";

    if (activeCategory === "all") {
      CATEGORIES.forEach(cat => {
        const catArtifacts = filtered.filter(a => a.category === cat.id);
        if (catArtifacts.length === 0) return;
        html += `<div class="section-header"><h2>${cat.icon} ${cat.id}</h2><p>${cat.description}</p></div>`;
        html += `<div class="artifact-grid">`;
        catArtifacts.forEach(a => { html += cardHtml(a); });
        html += `</div>`;
      });
    } else {
      const catInfo = CATEGORIES.find(c => c.id === activeCategory);
      if (catInfo) {
        html += `<div class="section-header"><h2>${catInfo.icon} ${catInfo.id}</h2><p>${catInfo.description}</p></div>`;
      }
      html += `<div class="artifact-grid">`;
      filtered.forEach(a => { html += cardHtml(a); });
      html += `</div>`;
    }

    mainContent.innerHTML = html;

    mainContent.querySelectorAll(".artifact-card").forEach(el => {
      el.addEventListener("click", () => {
        const artifact = ARTIFACTS.find(a => a.id === el.dataset.id);
        if (artifact) showDetail(artifact);
      });
    });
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

  // ===================== DETAIL VIEW =====================

  function showDetail(a) {
    const collKeys = Object.keys(a.collection);

    detailPanel.innerHTML = `
      <div class="detail-header">
        <h2>${escHtml(a.name)} <span class="category-badge ${badgeClass(a.category)}">${a.category}</span></h2>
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
            ${a.mitre.map(m => `<span class="mitre-tag">${m}</span>`).join("")}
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
  renderCards();
});
