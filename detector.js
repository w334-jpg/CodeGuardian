/**
 * CodeGuardian Web - Detector with Auto Language Detection
 */

const Detector = (function() {
  'use strict';

  // Detection rules
  const rules = [
    // HALLUCINATION RULES
    { id:'HAL-001', name:'不存在API调用', severity:'critical', category:'hallucination', lang:['typescript','javascript','python'], desc:'调用了不存在的API或函数', patterns:[/\bfindUserByIdNotExist\b/,/\bgetFakeData\b/,/\bfetchNonExistentEndpoint\b/], fix:'请验证该函数在文档中是否存在' },
    { id:'HAL-002', name:'错误依赖版本', severity:'high', category:'hallucination', lang:['typescript','javascript','python'], desc:'引用了不存在的包版本', patterns:[/999\.999\.999/,/0\.0\.0-unreleased/], fix:'请检查有效的版本号' },
    { id:'HAL-003', name:'虚假函数名', severity:'critical', category:'hallucination', lang:['typescript','javascript','python'], desc:'函数名看起来是伪造的', patterns:[/\bfakeFunction\b/,/\btodoFunction\b/,/\bwillBeImplemented\b/], fix:'请替换为正确的函数名' },
    { id:'HAL-004', name:'错误模块路径', severity:'high', category:'hallucination', lang:['typescript','javascript'], desc:'从不存在的路径导入', patterns:[/@\/nonexistent\//,/@\/fake-module\//], fix:'请验证模块路径是否存在' },
    { id:'HAL-005', name:'参数不匹配', severity:'medium', category:'hallucination', lang:['typescript','javascript','python'], desc:'函数参数数量不正确', patterns:[/\w+\(['"`][^'"`]*['"`],\s*\d+\s*\)/], fix:'请检查函数签名' },
    { id:'HAL-006', name:'类型不兼容', severity:'medium', category:'hallucination', lang:['typescript','javascript'], desc:'值类型与期望类型不匹配', patterns:[/const\s+\w+:\s*string\s*=\s*\d+/], fix:'请转换值为正确类型' },
    { id:'HAL-007', name:'未定义变量', severity:'critical', category:'hallucination', lang:['typescript','javascript','python'], desc:'引用了未定义的变量', patterns:[/\b(undifined|mispelled|typoVar)\w*\b/], fix:'请在使用前定义变量' },
    { id:'HAL-008', name:'拼写错误', severity:'low', category:'hallucination', lang:['typescript','javascript','python'], desc:'标识符名称拼写错误', patterns:[/\bfucntion\b/,/\bdefin\b/,/\blenght\b/,/\bwidht\b/], fix:'请更正拼写' },
    { id:'HAL-009', name:'不存在的方法', severity:'high', category:'hallucination', lang:['typescript','javascript'], desc:'调用了不存在的方法', patterns:[/\.toStrng\b/,/\.toLocaleLower\b/,/\.toLocaleUpper\b/], fix:'请检查库文档' },
    { id:'HAL-010', name:'过时API', severity:'medium', category:'hallucination', lang:['typescript','javascript','python'], desc:'使用了已弃用的API', patterns:[/callback\s*\(/,/\.success\s*\(/,/\.error\s*\(/], fix:'请更新为推荐API' },
    // SECURITY RULES
    { id:'SEC-001', name:'SQL注入', severity:'critical', category:'security', lang:['typescript','javascript','python'], desc:'SQL查询可能被注入攻击', patterns:[/query\s*=\s*[`'"].*\$\{/,/SELECT.*\+.*FROM/,/INSERT.*\+.*INTO/,/`SELECT.*\$\{.*\}`/], fix:'请使用参数化查询' },
    { id:'SEC-002', name:'XSS漏洞', severity:'critical', category:'security', lang:['typescript','javascript'], desc:'可能存在跨站脚本攻击', patterns:[/\.innerHTML\s*=/,/\.innerText\s*=/,/,/document\.write\s*\(/], fix:'请使用textContent或清理输入' },
    { id:'SEC-003', name:'硬编码凭据', severity:'critical', category:'security', lang:['typescript','javascript','python'], desc:'发现硬编码的密钥或密码', patterns:[/api[_-]?key\s*[:=]\s*['"][^'"]{8,}['"]/i,/(?:password|passwd|pwd)\s*[:=]\s*['"][^'"]{4,}['"]/i,/sk-[A-Za-z0-9]{32,}/,/ghp_[A-Za-z0-9]{36}/], fix:'请使用环境变量' },
    { id:'SEC-004', name:'不安全反序列化', severity:'high', category:'security', lang:['typescript','javascript','python'], desc:'不安全的反序列化可能导致代码执行', patterns:[/pickle\.loads?\(/,/\byaml\.load\s*\(/,/\beval\s*\(/,/new\s+Function\s*\(/], fix:'请使用安全方法如yaml.safe_load' },
    { id:'SEC-005', name:'路径遍历', severity:'high', category:'security', lang:['typescript','javascript','python'], desc:'文件路径可能被操纵', patterns:[/readFile\s*\([^)]*\+[^)]*\)/,/open\s*\([^)]*\+[^)]*\)/,/require\s*\([^)]*\+[^)]*\)/], fix:'请使用path.join并验证路径' },
    { id:'SEC-006', name:'命令注入', severity:'critical', category:'security', lang:['typescript','javascript','python'], desc:'Shell命令可能被注入', patterns:[/exec\s*\([^'"`]*\+[^'"`]*\)/,/spawn\s*\([^)]*shell\s*:\s*true/], fix:'请使用数组参数' },
    { id:'SEC-007', name:'敏感信息泄露', severity:'high', category:'security', lang:['typescript','javascript','python'], desc:'敏感信息被记录', patterns:[/console\.log\s*\([^)]*(?:password|secret|token|key|credential)[^)]*\)/i], fix:'请从日志中移除敏感数据' },
    { id:'SEC-008', name:'不安全加密', severity:'high', category:'security', lang:['typescript','javascript','python'], desc:'使用了不安全的加密算法', patterns:[/md5/i,/sha1(?!\w)/i,/\bDES\b/,/\bRC4\b/,/createCipher/], fix:'请使用AES-256等安全算法' },
    { id:'SEC-009', name:'危险Eval', severity:'critical', category:'security', lang:['typescript','javascript','python'], desc:'使用eval可能导致代码注入', patterns:[/\beval\s*\(/,/\bFunction\s*\(/,/,/setTimeout\s*\(['"`]/,/,/setInterval\s*\(['"`]/], fix:'避免使用eval' },
    { id:'SEC-010', name:'CORS配置错误', severity:'medium', category:'security', lang:['typescript','javascript'], desc:'CORS允许所有来源', patterns:[/Access-Control-Allow-Origin\s*:\s*\*/], fix:'请指定精确的允许来源' },
  ];

  // Language detection patterns
  const languagePatterns = {
    python: [
      /^import\s+\w+/m, /^from\s+\w+\s+import/m, /\bdef\s+\w+\s*\(/,
      /\bclass\s+\w+.*:/, /print\s*\(/, /\bself\b/, /:\s*$/m,
      /elif\s+\w+:/, /except\s+.*:/, /lambda\s+/
    ],
    typescript: [
      /:\s*(string|number|boolean|any|void|never)\b/,
      /interface\s+\w+/, /type\s+\w+\s*=/, /<\w+>/,
      /as\s+(string|number|any)/, /:\s*\w+\[\]/, /import\s+.*\s+from\s+['"]/
    ],
    javascript: [
      /\bconst\s+\w+\s*=/, /\blet\s+\w+\s*=/, /\bvar\s+\w+\s*=/,
      /function\s+\w+\s*\(/, /=>\s*[{(]/, /\bexport\s+(default\s+)?/,
      /require\s*\(/, /module\.exports/, /console\.\w+/
    ]
  };

  // Auto-detect language from code
  function detectLanguage(code) {
    const scores = { python: 0, typescript: 0, javascript: 0 };

    // Check Python patterns
    for (const pattern of languagePatterns.python) {
      if (pattern.test(code)) scores.python += 2;
    }

    // Check TypeScript patterns (higher specificity)
    for (const pattern of languagePatterns.typescript) {
      if (pattern.test(code)) scores.typescript += 3;
    }

    // Check JavaScript patterns
    for (const pattern of languagePatterns.javascript) {
      if (pattern.test(code)) scores.javascript += 1;
    }

    // TypeScript specific indicators
    if (/: \w+/.test(code)) scores.typescript += 2;
    if (/<[A-Z]\w*>/.test(code)) scores.typescript += 2;

    // Python specific indicators
    if (/^\s{4}/m.test(code)) scores.python += 2;
    if (/__init__/.test(code)) scores.python += 3;
    if (/\.py\b/.test(code)) scores.python += 2;

    // JavaScript specific indicators
    if (/\.js\b/.test(code)) scores.javascript += 2;
    if (/document\./.test(code)) scores.javascript += 2;
    if (/window\./.test(code)) scores.javascript += 2;

    // Find winner
    const winner = Object.entries(scores).reduce((a, b) => b[1] > a[1] ? b : a, ['unknown', 0]);

    // Minimum threshold
    if (winner[1] < 2) return 'javascript'; // Default to JavaScript

    // If TypeScript and JavaScript are close, prefer TypeScript if type annotations found
    if (scores.typescript >= scores.javascript && scores.typescript >= scores.python) {
      return 'typescript';
    }
    if (scores.python > scores.javascript && scores.python > scores.typescript) {
      return 'python';
    }

    return 'javascript';
  }

  // Main analysis function
  function analyze(code, language) {
    const issues = [];
    const lines = code.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const rule of rules) {
        if (!rule.lang.includes(language)) continue;
        for (const pattern of rule.patterns) {
          if (pattern.test(line)) {
            issues.push({
              ruleId: rule.id,
              ruleName: rule.name,
              severity: rule.severity,
              category: rule.category,
              line: i + 1,
              message: rule.desc,
              fix: rule.fix
            });
            break;
          }
        }
      }
    }
    return issues;
  }

  // Auto-detect and analyze
  function analyzeWithAutoDetect(code) {
    const language = detectLanguage(code);
    const issues = analyze(code, language);
    return { language, issues };
  }

  return {
    analyze,
    analyzeWithAutoDetect,
    detectLanguage
  };
})();

// Export for Node.js
if (typeof module !== 'undefined' && module.exports) {
  module.exports = Detector;
}
