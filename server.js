/**
 * CodeGuardian Web Server
 * Simple static file server with API endpoint
 */

const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;

// MIME types
const mimeTypes = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css',
  '.js': 'application/javascript',
  '.json': 'application/json',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon'
};

// Detection rules (inline for server)
const rules = [
  { id:'HAL-001', name:'不存在API调用', severity:'critical', category:'hallucination', lang:['typescript','javascript','python'], desc:'调用了不存在的API或函数', patterns:/findUserByIdNotExist|getFakeData|fetchNonExistentEndpoint|callFakeService/, fix:'请验证该函数在文档中是否存在' },
  { id:'HAL-002', name:'错误依赖版本', severity:'high', category:'hallucination', lang:['typescript','javascript','python'], desc:'引用了不存在的包版本', patterns:/999\.999\.999|0\.0\.0-unreleased/, fix:'请检查有效的版本号' },
  { id:'HAL-003', name:'虚假函数名', severity:'critical', category:'hallucination', lang:['typescript','javascript','python'], desc:'函数名看起来是伪造的', patterns:/fakeFunction|todoFunction|willBeImplemented/, fix:'请替换为正确的函数名' },
  { id:'HAL-007', name:'未定义变量', severity:'critical', category:'hallucination', lang:['typescript','javascript','python'], desc:'引用了未定义的变量', patterns:/undifined|mispelled|typoVar/, fix:'请在使用前定义变量' },
  { id:'HAL-008', name:'拼写错误', severity:'low', category:'hallucination', lang:['typescript','javascript','python'], desc:'标识符名称拼写错误', patterns:/fucntion|defin|lenght|widht|hegiht/, fix:'请更正拼写' },
  { id:'SEC-001', name:'SQL注入', severity:'critical', category:'security', lang:['typescript','javascript','python'], desc:'SQL查询可能被注入攻击', patterns:/query\s*=\s*`.*\$\{|SELECT.*\+.*FROM|INSERT.*\+.*INTO/, fix:'请使用参数化查询' },
  { id:'SEC-002', name:'XSS漏洞', severity:'critical', category:'security', lang:['typescript','javascript'], desc:'可能存在跨站脚本攻击', patterns:/\.innerHTML\s*=|document\.write/, fix:'请使用textContent或清理输入' },
  { id:'SEC-003', name:'硬编码凭据', severity:'critical', category:'security', lang:['typescript','javascript','python'], desc:'发现硬编码的密钥或密码', patterns:/api[_-]?key\s*[:=]\s*['"][^'"]{8,}['"]|sk-[A-Za-z0-9]{32,}|ghp_[A-Za-z0-9]{36}/i, fix:'请使用环境变量' },
  { id:'SEC-004', name:'不安全反序列化', severity:'high', category:'security', lang:['typescript','javascript','python'], desc:'不安全的反序列化可能导致代码执行', patterns:/pickle\.loads|yaml\.load\s*\(|eval\s*\(/, fix:'请使用安全方法' },
  { id:'SEC-006', name:'命令注入', severity:'critical', category:'security', lang:['typescript','javascript','python'], desc:'Shell命令可能被注入', patterns:/exec\([^'"`]*\+[^'"`]*\)|`[^`]*\$\{[^}]+\}[^`]*`/, fix:'请使用数组参数' },
  { id:'SEC-009', name:'危险Eval', severity:'critical', category:'security', lang:['typescript','javascript','python'], desc:'使用eval可能导致代码注入', patterns:/\beval\s*\(|Function\s*\(/, fix:'避免使用eval' },
];

// Fast detection function
function detect(code, lang) {
  const issues = [];
  const lines = code.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const rule of rules) {
      if (!rule.lang.includes(lang)) continue;
      if (rule.patterns.test(line)) {
        issues.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          category: rule.category,
          line: i + 1,
          message: rule.desc,
          fix: rule.fix
        });
      }
    }
  }
  return issues;
}

// Auto-detect programming language
function detectLanguage(code) {
  const scores = { python: 0, typescript: 0, javascript: 0 };

  // Python indicators
  if (/^import\s+\w+/m.test(code)) scores.python += 2;
  if (/^from\s+\w+\s+import/m.test(code)) scores.python += 2;
  if (/\bdef\s+\w+\s*\(/.test(code)) scores.python += 2;
  if (/\bclass\s+\w+.*:/.test(code)) scores.python += 2;
  if (/\bself\b/.test(code)) scores.python += 2;
  if (/\bprint\s*\(/.test(code)) scores.python += 1;
  if (/elif\s+\w+/.test(code)) scores.python += 2;
  if (/except\s+.*:/.test(code)) scores.python += 2;
  if (/\b__init__\b/.test(code)) scores.python += 3;

  // TypeScript indicators
  if (/: (string|number|boolean|any|void|never)\b/.test(code)) scores.typescript += 3;
  if (/\binterface\s+\w+/.test(code)) scores.typescript += 3;
  if (/\btype\s+\w+\s*=/.test(code)) scores.typescript += 3;
  if (/: \w+\[\]/.test(code)) scores.typescript += 2;
  if (/\bimport\s+.*\s+from\s+['"]/.test(code)) scores.typescript += 1;

  // JavaScript indicators
  if (/\bconst\s+\w+\s*=/.test(code)) scores.javascript += 1;
  if (/\blet\s+\w+\s*=/.test(code)) scores.javascript += 1;
  if (/\bfunction\s+\w+\s*\(/.test(code)) scores.javascript += 1;
  if (/=>\s*[{(]/.test(code)) scores.javascript += 2;
  if (/\bexport\s+/.test(code)) scores.javascript += 1;
  if (/require\s*\(/.test(code)) scores.javascript += 2;
  if (/document\./.test(code)) scores.javascript += 3;
  if (/window\./.test(code)) scores.javascript += 3;

  // Find winner
  if (scores.python > scores.javascript && scores.python > scores.typescript) return 'python';
  if (scores.typescript > scores.javascript) return 'typescript';
  return 'javascript';
}

// Parse request body
function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

// Create HTTP server
const server = http.createServer(async (req, res) => {
  // CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  // API endpoint
  if (req.url === '/api/analyze' && req.method === 'POST') {
    try {
      const { code, language } = await parseBody(req);
      const startTime = Date.now();

      // Auto-detect language if not provided
      const detectedLang = language || detectLanguage(code || '');
      const issues = detect(code || '', detectedLang);
      const duration = Date.now() - startTime;

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        success: true,
        totalIssues: issues.length,
        issues,
        duration,
        language: detectedLang,
        autoDetected: !language
      }));
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ success: false, error: e.message }));
    }
    return;
  }

  // Language detection endpoint
  if (req.url === '/api/detect' && req.method === 'POST') {
    try {
      const { code } = await parseBody(req);
      const language = detectLanguage(code || '');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ language }));
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: e.message }));
    }
    return;
  }

  // Health check
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', uptime: process.uptime() }));
    return;
  }

  // Serve static files
  let filePath = req.url === '/' ? '/index.html' : req.url;
  filePath = path.join(__dirname, filePath);

  // Security: prevent directory traversal
  if (!filePath.startsWith(__dirname)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  const ext = path.extname(filePath);
  const contentType = mimeTypes[ext] || 'text/plain';

  fs.readFile(filePath, (err, data) => {
    if (err) {
      // Try index.html for SPA routing
      fs.readFile(path.join(__dirname, 'index.html'), (err2, data2) => {
        if (err2) {
          res.writeHead(404);
          res.end('Not Found');
        } else {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(data2);
        }
      });
    } else {
      res.writeHead(200, { 'Content-Type': contentType });
      res.end(data);
    }
  });
});

server.listen(PORT, () => {
  console.log(`
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   🛡️  CodeGuardian Web Server                            ║
║                                                           ║
║   Server running at:                                      ║
║   📍 http://localhost:${PORT}                              ║
║                                                           ║
║   Or use your network IP:                                 ║
║   📍 http://${getLocalIP()}:${PORT}                          ║
║                                                           ║
║   Press Ctrl+C to stop                                    ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
  `);
});

// Get local IP address
function getLocalIP() {
  const nets = require('os').networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name]) {
      if (net.family === 'IPv4' && !net.internal) {
        return net.address;
      }
    }
  }
  return '127.0.0.1';
}

// Graceful shutdown
process.on('SIGINT', () => {
  console.log('\nShutting down server...');
  server.close(() => {
    console.log('Server stopped.');
    process.exit(0);
  });
});
