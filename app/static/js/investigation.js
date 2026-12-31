document.addEventListener("DOMContentLoaded", () => {
  // Investigation 7-tab switcher
  const tabBtns = document.querySelectorAll(".eg-tab-btn[data-tab]");
  const tabPanes = document.querySelectorAll(".eg-tab-pane[data-tab-pane]");

  const activateTab = (tabName) => {
    tabBtns.forEach((btn) => btn.classList.toggle("is-active", btn.dataset.tab === tabName));
    tabPanes.forEach((pane) => pane.classList.toggle("is-active", pane.dataset.tabPane === tabName));
  };

  tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  });

  // Card footer shortcut buttons ("View All IOCs", "Check Details", "Read Full Analysis")
  document.querySelectorAll("[data-jump-tab]").forEach((trigger) => {
    trigger.addEventListener("click", () => {
      activateTab(trigger.dataset.jumpTab);
      const tabBar = document.querySelector(".eg-tabs-bar");
      if (tabBar) tabBar.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
  });

  // Raw Email Modal
  const rawModal = document.getElementById("egRawModal");
  const openRawBtn = document.getElementById("egOpenRawBtn");
  const closeRawBtns = document.querySelectorAll("[data-close-modal]");

  if (rawModal && openRawBtn) {
    openRawBtn.addEventListener("click", () => rawModal.classList.add("is-open"));
    closeRawBtns.forEach((b) => b.addEventListener("click", () => rawModal.classList.remove("is-open")));
    rawModal.addEventListener("click", (e) => {
      if (e.target === rawModal) rawModal.classList.remove("is-open");
    });
  }

  // Dropzone Drag & Drop UX for .eml / .msg / file uploads
  const dropzone = document.getElementById("egDropzone");
  const fileInput = document.getElementById("egFileInput");
  const fileLabel = document.getElementById("egSelectedFile");

  if (dropzone && fileInput) {
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("is-dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("is-dragover");
      if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        fileInput.files = e.dataTransfer.files;
        if (fileLabel) fileLabel.textContent = `Selected: ${e.dataTransfer.files[0].name}`;
      }
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files.length > 0 && fileLabel) {
        fileLabel.textContent = `Selected: ${fileInput.files[0].name}`;
      }
    });
  }
});
