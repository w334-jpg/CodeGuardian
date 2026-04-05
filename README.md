# CodeGuardian Web 应用

AI 代码守护者的独立 Web 版本，无需后端服务器，所有检测逻辑在浏览器本地运行。

## 功能特性

- 🛡️ **离线运行** - 无需网络连接，保护代码隐私
- 🔍 **一键分析** - 快速检测代码问题
- 📊 **可视化结果** - 图表和表格展示问题分布
- 📱 **跨平台支持** - Windows/macOS/Linux/iOS/Android
- 🎨 **现代界面** - 响应式设计，深色主题

## 使用方式

### 方式一：直接浏览器打开（推荐）

1. 双击 `standalone/index.html` 文件
2. 在浏览器中打开
3. 输入代码，点击"一键分析"

> 首次加载需要网络连接以获取 Chart.js 库。之后可离线使用。

### 方式二：本地服务器

```bash
# 使用 Python
cd web
python -m http.server 8080

# 或使用 Node.js
npx serve .

# 然后访问 http://localhost:8080
```

### 方式三：Electron 桌面应用

```bash
cd web
npm install
npm start
```

## 检测规则

### 幻影检测 (HAL-*)

| ID | 名称 | 严重度 |
|----|------|--------|
| HAL-001 | 不存在 API 调用 | 严重 |
| HAL-002 | 错误依赖版本 | 高 |
| HAL-003 | 虚假函数名 | 严重 |
| HAL-004 | 错误模块路径 | 高 |
| HAL-005 | 参数不匹配 | 中 |
| HAL-006 | 类型不兼容 | 中 |
| HAL-007 | 未定义变量 | 严重 |
| HAL-008 | 拼写错误 | 低 |
| HAL-009 | 不存在的方法 | 高 |
| HAL-010 | 过时 API | 中 |

### 安全漏洞 (SEC-*)

| ID | 名称 | 严重度 |
|----|------|--------|
| SEC-001 | SQL 注入 | 严重 |
| SEC-002 | XSS 漏洞 | 严重 |
| SEC-003 | 硬编码凭据 | 严重 |
| SEC-004 | 不安全反序列化 | 高 |
| SEC-005 | 路径遍历 | 高 |
| SEC-006 | 命令注入 | 严重 |
| SEC-007 | 敏感信息泄露 | 高 |
| SEC-008 | 不安全加密 | 高 |
| SEC-009 | 危险 Eval | 严重 |
| SEC-010 | CORS 配置错误 | 中 |

## 技术栈

- **前端**: 原生 HTML/CSS/JavaScript
- **图表**: Chart.js
- **编辑器**: CodeMirror (完整版)
- **桌面打包**: Electron

## 文件结构

```
web/
├── index.html          # 入口页面 (使用 CDN)
├── standalone/
│   └── index.html     # 独立版本 (内联样式)
├── styles.css          # 样式文件
├── app.js             # 应用逻辑
├── detector.js        # 检测引擎
└── electron/          # Electron 打包
    ├── main.js
    └── preload.js
```

## 隐私说明

所有代码分析都在本地浏览器完成，代码不会上传到任何服务器。
