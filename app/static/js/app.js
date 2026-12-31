document.addEventListener("DOMContentLoaded", () => {
  const sidebar = document.getElementById("egSidebar");
  const backdrop = document.getElementById("egSidebarBackdrop");
  const mobileBtn = document.getElementById("egMobileMenuBtn");

  if (mobileBtn && sidebar && backdrop) {
    const toggleSidebar = (open) => {
      sidebar.classList.toggle("is-open", open);
      backdrop.classList.toggle("is-open", open);
    };
    mobileBtn.addEventListener("click", () => toggleSidebar(!sidebar.classList.contains("is-open")));
    backdrop.addEventListener("click", () => toggleSidebar(false));
  }

  const setupDropdown = (btnId, panelId) => {
    const btn = document.getElementById(btnId);
    const panel = document.getElementById(panelId);
    if (!btn || !panel) return;
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = !panel.classList.contains("is-open");
      document.querySelectorAll(".eg-dropdown-panel.is-open").forEach((el) => el.classList.remove("is-open"));
      if (willOpen) panel.classList.add("is-open");
      btn.setAttribute("aria-expanded", String(willOpen));
    });
  };

  setupDropdown("egNotifBtn", "egNotifPanel");
  setupDropdown("egProfileBtn", "egProfilePanel");

  document.addEventListener("click", (e) => {
    if (!e.target.closest(".eg-dropdown-wrap")) {
      document.querySelectorAll(".eg-dropdown-panel.is-open").forEach((el) => el.classList.remove("is-open"));
    }
  });
});
