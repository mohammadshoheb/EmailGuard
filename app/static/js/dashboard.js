document.addEventListener("DOMContentLoaded", () => {
  if (typeof Chart === "undefined") return;

  const activityEl = document.getElementById("egActivityChart");
  if (activityEl && window.EG_DASHBOARD_DATA) {
    const act = window.EG_DASHBOARD_DATA.activity;
    new Chart(activityEl, {
      type: "line",
      data: {
        labels: act.labels,
        datasets: [
          {
            label: "Total Investigations",
            data: act.total,
            borderColor: "#3b82f6",
            backgroundColor: "rgba(59, 130, 246, 0.16)",
            fill: true,
            tension: 0.35,
            borderWidth: 2.2,
            pointRadius: 3.5,
            pointBackgroundColor: "#60a5fa",
          },
          {
            label: "Malicious / High Risk",
            data: act.malicious,
            borderColor: "#ef4444",
            backgroundColor: "rgba(239, 68, 68, 0.12)",
            fill: true,
            tension: 0.35,
            borderWidth: 2,
            pointRadius: 3.5,
            pointBackgroundColor: "#f87171",
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { labels: { color: "#94a3b8", boxWidth: 12, font: { size: 11 } } },
        },
        scales: {
          x: {
            grid: { color: "rgba(56, 139, 253, 0.08)" },
            ticks: { color: "#7c93ba", font: { size: 11 } },
          },
          y: {
            beginAtZero: true,
            ticks: { precision: 0, color: "#7c93ba", font: { size: 11 } },
            grid: { color: "rgba(56, 139, 253, 0.08)" },
          },
        },
      },
    });
  }

  const distEl = document.getElementById("egThreatDistChart");
  if (distEl && window.EG_DASHBOARD_DATA) {
    const risk = window.EG_DASHBOARD_DATA.risk;
    const sum = risk.Low + risk.Medium + risk.High + risk.Critical;
    new Chart(distEl, {
      type: "doughnut",
      data: {
        labels: ["Low Risk", "Medium Risk", "High Risk", "Critical Risk"],
        datasets: [
          {
            data: sum > 0 ? [risk.Low, risk.Medium, risk.High, risk.Critical] : [0, 0, 0, 0],
            backgroundColor: ["#10b981", "#f59e0b", "#f97316", "#ef4444"],
            borderColor: "#0b1326",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "66%",
        plugins: {
          legend: {
            position: "bottom",
            labels: { color: "#94a3b8", padding: 14, boxWidth: 11, font: { size: 11 } },
          },
        },
      },
    });
  }
});
