document.addEventListener("DOMContentLoaded", () => {
  const sidebar     = document.getElementById("sidebar");
  const mainContent = document.getElementById("main-content");
  const searchInput = document.getElementById("search");
  const overlay     = document.getElementById("detail-overlay");
  const detailPanel = document.getElementById("detail-panel");
  const statTotal   = document.getElementById("stat-total");
  const statCat     = document.getElementById("stat-categories");
  const statMitre   = document.getElementById("stat-mitre");

  let activeCategory = "all";
  let searchQuery    = "";

  // Stats
  const allMitre = new Set();
  ARTIFACTS.forEach(a => a.mitre.forEach(m => allMitre.add(m)));
  statTotal.textContent = ARTIFACTS.length;
  statCat.textContent   = CATEGORIES.length;
  statMitre.textContent = allMitre.size;

  // Build sidebar
  function buildSidebar() {
    let html = `<h3>Categories</h3>`;
    html += `<div class="sidebar-item ${activeCategory === 'all' ? 'active' : ''}" data-cat="all">
      <span>\u2302</span> All Artifacts
      <span class="count">${ARTIFACTS.length}</span>
    </div>`;

    CATEGORIES.forEach(cat => {
      const count = ARTIFACTS.filter(a => a.category === cat.id).length;
      html += `<div class="sidebar-item ${activeCategory === cat.id ? 'active' : ''}" data-cat="${cat.id}">
        <span>${cat.icon}</span> ${cat.id}
        <span class="count">${count}</span>
      </div>`;
    });

    sidebar.innerHTML = html;

    sidebar.querySelectorAll(".sidebar-item").forEach(el => {
      el.addEventListener("click", () => {
        activeCategory = el.dataset.cat;
        buildSidebar();
        renderCards();
      });
    });
  }

  // Badge class for category
  function badgeClass(cat) {
    const map = {
      "Execution": "badge-execution",
      "File System": "badge-filesystem",
      "Registry": "badge-registry",
      "Event Logs": "badge-eventlogs",
      "Network": "badge-network",
      "User Activity": "badge-useractivity",
      "Persistence": "badge-persistence"
    };
    return map[cat] || "";
  }

  // Filter artifacts
  function getFiltered() {
    return ARTIFACTS.filter(a => {
      const matchCat = activeCategory === "all" || a.category === activeCategory;
      if (!searchQuery) return matchCat;

      const q = searchQuery.toLowerCase();
      const matchSearch =
        a.name.toLowerCase().includes(q) ||
        a.description.toLowerCase().includes(q) ||
        a.category.toLowerCase().includes(q) ||
        a.paths.some(p => p.toLowerCase().includes(q)) ||
        a.tools.some(t => t.toLowerCase().includes(q)) ||
        a.evidence.some(e => e.toLowerCase().includes(q)) ||
        a.questions.some(qu => qu.toLowerCase().includes(q)) ||
        a.mitre.some(m => m.toLowerCase().includes(q));

      return matchCat && matchSearch;
    });
  }

  // Render artifact cards
  function renderCards() {
    const filtered = getFiltered();

    if (filtered.length === 0) {
      mainContent.innerHTML = `
        <div class="no-results">
          <h3>No artifacts found</h3>
          <p>Try a different search or category</p>
        </div>`;
      return;
    }

    // Group by category if showing all
    let html = "";

    if (activeCategory === "all" && !searchQuery) {
      CATEGORIES.forEach(cat => {
        const catArtifacts = filtered.filter(a => a.category === cat.id);
        if (catArtifacts.length === 0) return;

        html += `<div class="section-header">
          <h2>${cat.icon} ${cat.id}</h2>
          <p>${cat.description}</p>
        </div>`;
        html += `<div class="artifact-grid">`;
        catArtifacts.forEach(a => { html += cardHtml(a); });
        html += `</div><br>`;
      });
    } else {
      const catInfo = CATEGORIES.find(c => c.id === activeCategory);
      if (catInfo) {
        html += `<div class="section-header">
          <h2>${catInfo.icon} ${catInfo.id}</h2>
          <p>${catInfo.description}</p>
        </div>`;
      } else if (searchQuery) {
        html += `<div class="section-header">
          <h2>Search results</h2>
          <p>${filtered.length} artifact${filtered.length > 1 ? 's' : ''} found for "${searchQuery}"</p>
        </div>`;
      }
      html += `<div class="artifact-grid">`;
      filtered.forEach(a => { html += cardHtml(a); });
      html += `</div>`;
    }

    mainContent.innerHTML = html;

    // Attach click handlers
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
          <h3>${a.name}</h3>
          <span class="category-badge ${badgeClass(a.category)}">${a.category}</span>
        </div>
        <p>${a.description}</p>
        <div class="paths">
          ${a.paths.slice(0, 2).map(p => `<span class="path-tag">${escHtml(p)}</span>`).join("")}
        </div>
      </div>`;
  }

  // Show artifact detail
  function showDetail(a) {
    const collKeys = Object.keys(a.collection);

    detailPanel.innerHTML = `
      <div class="detail-header">
        <h2>${a.name} <span class="category-badge ${badgeClass(a.category)}">${a.category}</span></h2>
        <button class="detail-close" id="detail-close">&times;</button>
      </div>
      <div class="detail-body">

        <div class="detail-section">
          <h4>Description</h4>
          <p>${a.description}</p>
        </div>

        <div class="detail-section">
          <h4>Location</h4>
          <div class="detail-paths">
            ${a.paths.map(p => `<div class="detail-path">${escHtml(p)}</div>`).join("")}
          </div>
        </div>

        <div class="detail-section">
          <h4>Format</h4>
          <p>${a.format}</p>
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

    // Close button
    document.getElementById("detail-close").addEventListener("click", closeDetail);

    // Code tabs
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

  // Close on overlay click
  overlay.addEventListener("click", (e) => {
    if (e.target === overlay) closeDetail();
  });

  // Close on Escape
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeDetail();
  });

  // Search
  searchInput.addEventListener("input", (e) => {
    searchQuery = e.target.value.trim();
    renderCards();
  });

  // Keyboard shortcut: / to focus search
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && document.activeElement !== searchInput) {
      e.preventDefault();
      searchInput.focus();
    }
  });

  function escHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  // Init
  buildSidebar();
  renderCards();
});
