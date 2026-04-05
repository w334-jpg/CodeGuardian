/**
 * CodeGuardian Web Application
 * Optimized with server-side API support and auto language detection
 */

(function() {
  'use strict';

  // State
  let editor = null;
  let pieChart = null;
  let barChart = null;
  let currentIssues = [];
  let currentLanguage = 'javascript';

  // Language display names
  const langNames = { javascript: 'JavaScript', typescript: 'TypeScript', python: 'Python' };

  // Sample code
  const sampleCode = {
    typescript: `// TypeScript 示例代码
const API_KEY = 'sk-1234567890abcdefghijklmnop'; // SEC-003
const query = \`SELECT * FROM users WHERE id = \${userId}\`; // SEC-001
document.getElementById('x').innerHTML = input; // SEC-002
eval(userCode); // SEC-009
db.findUserByIdNotExist(id); // HAL-001`,
    javascript: `// JavaScript 示例代码
const PASSWORD = 'secret123'; // SEC-003
const sql = "SELECT * FROM users WHERE name = '" + name + "'"; // SEC-001
element.innerHTML = userInput; // SEC-002
eval(code); // SEC-009
exec('ls ' + dir); // SEC-006`,
    python: `# Python 示例代码
API_KEY = "sk-1234567890abcdefghijklmnop" # SEC-003
query = f"SELECT * FROM users WHERE name = '{name}'" # SEC-001
data = yaml.load(user_input) # SEC-004
import pickle; pickle.loads(data) # SEC-004`
  };

  // Initialize
  function init() {
    initEditor();
    initEventListeners();
    initCharts();
    showEmptyState();
  }

  // Initialize CodeMirror
  function initEditor() {
    const textarea = document.getElementById('code-editor');
    editor = CodeMirror.fromTextArea(textarea, {
      mode: 'javascript',
      theme: 'dracula',
      lineNumbers: true,
      lineWrapping: true,
      indentUnit: 2,
      tabSize: 2,
      autoCloseBrackets: true
    });
    editor.setSize('100%', '100%');
  }

  // Event listeners
  function initEventListeners() {
    document.getElementById('analyze-btn').addEventListener('click', runAnalysis);
    document.getElementById('clear-btn').addEventListener('click', clearEditor);
    document.getElementById('sample-btn').addEventListener('click', loadSample);

    // Update mode hint when sample changes
    document.getElementById('language-select')?.addEventListener('change', function(e) {
      editor.setOption('mode', e.target.value === 'python' ? 'python' : 'javascript');
    });
  }

  // Initialize charts
  function initCharts() {
    const pieCtx = document.getElementById('pie-chart').getContext('2d');
    const barCtx = document.getElementById('bar-chart').getContext('2d');

    pieChart = new Chart(pieCtx, {
      type: 'doughnut',
      data: {
        labels: ['严重', '高危', '中危', '低危'],
        datasets: [{ data: [0,0,0,0], backgroundColor: ['#dc2626','#d946ef','#f59e0b','#3b82f6'], borderWidth: 0 }]
      },
      options: { responsive: true, plugins: { legend: { position: 'bottom', labels: { color: '#94a3b8' } } } }
    });

    barChart = new Chart(barCtx, {
      type: 'bar',
      data: {
        labels: ['幻影检测', '安全漏洞'],
        datasets: [{ data: [0,0], backgroundColor: ['#8b5cf6','#ef4444'], borderRadius: 4 }]
      },
      options: {
        responsive: true,
        scales: {
          y: { beginAtZero: true, ticks: { color: '#64748b', stepSize: 1 }, grid: { color: '#334155' } },
          x: { ticks: { color: '#94a3b8' }, grid: { display: false } }
        },
        plugins: { legend: { display: false } }
      }
    });
  }

  // Run analysis
  async function runAnalysis() {
    const code = editor.getValue();

    if (!code.trim()) {
      alert('请输入要分析的代码');
      return;
    }

    showLoading(true);

    try {
      let result;

      // Try server API first (supports auto language detection)
      try {
        const response = await fetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ code }) // No language - auto-detect
        });
        result = await response.json();
      } catch {
        // Fallback to local detection
        const localResult = Detector.analyzeWithAutoDetect(code);
        result = {
          issues: localResult.issues,
          language: localResult.language,
          autoDetected: true
        };
      }

      currentIssues = result.issues || [];
      currentLanguage = result.language || 'javascript';

      // Update language badge
      updateLanguageBadge(result.language, result.autoDetected);

      displayResults(currentIssues);
    } catch (error) {
      console.error('Analysis error:', error);
      alert('分析过程中发生错误');
    }
    showLoading(false);
  }

  // Update language badge display
  function updateLanguageBadge(language, autoDetected) {
    const badge = document.getElementById('lang-badge');
    if (badge) {
      const langName = langNames[language] || language;
      badge.textContent = autoDetected ? `自动检测: ${langName}` : langName;
      badge.className = `auto-detect-badge ${language}`;
    }
  }

  // Display results
  function displayResults(issues) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    const categories = { hallucination: 0, security: 0 };

    issues.forEach(i => {
      counts[i.severity]++;
      categories[i.category]++;
    });

    document.getElementById('critical-count').textContent = counts.critical;
    document.getElementById('high-count').textContent = counts.high;
    document.getElementById('medium-count').textContent = counts.medium;
    document.getElementById('low-count').textContent = counts.low;

    pieChart.data.datasets[0].data = [counts.critical, counts.high, counts.medium, counts.low];
    pieChart.update();
    barChart.data.datasets[0].data = [categories.hallucination, categories.security];
    barChart.update();

    const tbody = document.getElementById('issues-tbody');
    tbody.innerHTML = '';

    if (issues.length === 0) {
      document.getElementById('empty-state').classList.remove('hidden');
      document.getElementById('issues-container').style.display = 'none';
      document.getElementById('results-section').classList.add('has-results');
      return;
    }

    document.getElementById('empty-state').classList.add('hidden');
    document.getElementById('issues-container').style.display = 'block';
    document.getElementById('results-section').classList.add('has-results');

    const sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    issues.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity]);

    const sevText = { critical: '严重', high: '高危', medium: '中危', low: '低危' };
    const catText = { hallucination: '幻影', security: '安全' };

    issues.forEach(issue => {
      const row = document.createElement('tr');
      row.innerHTML = `
        <td><span class="severity-badge ${issue.severity}">${sevText[issue.severity]}</span></td>
        <td><span class="category-badge">${catText[issue.category]}</span></td>
        <td><span class="rule-id">${issue.ruleId}</span></td>
        <td>${escapeHtml(issue.message)}</td>
        <td><span class="location">行 ${issue.line}</span></td>
        <td><span class="fix-text">${escapeHtml(issue.fix)}</span></td>
      `;
      tbody.appendChild(row);
    });

    document.getElementById('results-section').scrollIntoView({ behavior: 'smooth' });
  }

  function showEmptyState() {
    document.getElementById('empty-state').classList.remove('hidden');
    document.getElementById('issues-container').style.display = 'none';
    updateLanguageBadge('javascript', true);
  }

  function clearEditor() {
    editor.setValue('');
    currentIssues = [];
    document.getElementById('critical-count').textContent = '0';
    document.getElementById('high-count').textContent = '0';
    document.getElementById('medium-count').textContent = '0';
    document.getElementById('low-count').textContent = '0';
    pieChart.data.datasets[0].data = [0,0,0,0];
    pieChart.update();
    barChart.data.datasets[0].data = [0,0];
    barChart.update();
    document.getElementById('issues-tbody').innerHTML = '';
    document.getElementById('results-section').classList.remove('has-results');
    updateLanguageBadge('javascript', true);
    showEmptyState();
  }

  function loadSample() {
    // Try auto-detect or use a mixed sample
    const code = sampleCode.javascript;
    editor.setValue(code);
    editor.focus();
  }

  function showLoading(show) {
    document.getElementById('loading-overlay').classList.toggle('active', show);
    document.getElementById('analyze-btn').disabled = show;
  }

  function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }

  // Start
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
