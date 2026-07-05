/* ============================================================
   charts.js — Chart.js renderers for the SSPA dashboard
   ============================================================ */

const CHART_COLORS = {
  critical: '#dc3545',
  high:     '#fd7e14',
  medium:   '#ffc107',
  low:      '#28a745',
  info:     '#6c757d',
};

// Keep references so we can destroy before re-creating
let severityChart = null;
let categoryChart = null;

/**
 * Ensure a fresh canvas exists inside the wrapper div.
 * Chart.js can corrupt the canvas on re-render; safest to replace it.
 */
function freshCanvas(canvasId) {
  const old = document.getElementById(canvasId);
  if (!old) return null;
  const wrapper = old.parentElement;
  // Replace with a brand new canvas
  const canvas = document.createElement('canvas');
  canvas.id = canvasId;
  wrapper.innerHTML = '';
  wrapper.appendChild(canvas);
  return canvas;
}

/**
 * Render the severity donut chart.
 */
function renderSeverityChart(canvasId, severityCounts) {
  if (severityChart) { severityChart.destroy(); severityChart = null; }

  const canvas = freshCanvas(canvasId);
  if (!canvas) return;

  const labels = ['critical', 'high', 'medium', 'low', 'info'];
  const data = labels.map(l => severityCounts[l] || 0);
  const colors = labels.map(l => CHART_COLORS[l]);

  // Skip if all zeros
  if (data.every(v => v === 0)) {
    canvas.parentElement.innerHTML = '<p class="text-text-muted text-center py-12">No findings</p>';
    return;
  }

  severityChart = new Chart(canvas, {
    type: 'doughnut',
    data: {
      labels: labels.map(l => l.toUpperCase()),
      datasets: [{
        data: data,
        backgroundColor: colors,
        borderColor: '#161b22',
        borderWidth: 2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '55%',
      animation: { animateRotate: true, duration: 800 },
      plugins: {
        legend: {
          position: 'bottom',
          labels: {
            color: '#c9d1d9',
            padding: 16,
            usePointStyle: true,
            pointStyleWidth: 10,
            font: { size: 11 },
          },
        },
        tooltip: {
          backgroundColor: '#161b22',
          titleColor: '#c9d1d9',
          bodyColor: '#c9d1d9',
          borderColor: '#30363d',
          borderWidth: 1,
        },
      },
    },
  });
}

/**
 * Render the category bar chart.
 */
function renderCategoryChart(canvasId, categoryCounts, categoryLabels) {
  if (categoryChart) { categoryChart.destroy(); categoryChart = null; }

  const canvas = freshCanvas(canvasId);
  if (!canvas) return;

  const keys = Object.keys(categoryCounts);
  const labels = keys.map(k => (categoryLabels && categoryLabels[k]) || k);
  const data = keys.map(k => categoryCounts[k]);

  if (data.every(v => v === 0)) {
    canvas.parentElement.innerHTML = '<p class="text-text-muted text-center py-12">No findings</p>';
    return;
  }

  categoryChart = new Chart(canvas, {
    type: 'bar',
    data: {
      labels: labels,
      datasets: [{
        data: data,
        backgroundColor: '#58a6ff',
        borderRadius: 4,
        maxBarThickness: 48,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 600 },
      scales: {
        x: {
          ticks: { color: '#8b949e', font: { size: 10 } },
          grid: { display: false },
          border: { color: '#30363d' },
        },
        y: {
          beginAtZero: true,
          ticks: { color: '#8b949e', font: { size: 10 } },
          grid: { color: 'rgba(48,54,61,0.4)' },
          border: { color: '#30363d' },
        },
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          backgroundColor: '#161b22',
          titleColor: '#c9d1d9',
          bodyColor: '#c9d1d9',
          borderColor: '#30363d',
          borderWidth: 1,
        },
      },
    },
  });
}

/**
 * Render a horizontal compliance score bar.
 */
function renderComplianceBar(container, score, label) {
  const color = score >= 80 ? '#28a745' : score >= 50 ? '#ffc107' : '#dc3545';
  container.innerHTML = `
    <div class="flex items-center gap-3 mb-1">
      <span class="text-sm font-bold" style="color:${color}">${score.toFixed(0)}%</span>
      <span class="text-xs text-text-muted">${label}</span>
    </div>
    <div class="progress-bar-bg">
      <div class="progress-bar-fill" style="width:0%;background:${color}"></div>
    </div>
  `;
  requestAnimationFrame(() => {
    const fill = container.querySelector('.progress-bar-fill');
    if (fill) fill.style.width = score + '%';
  });
}
