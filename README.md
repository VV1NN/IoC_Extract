# IoC Extractor

一個強大的 **Indicators of Compromise (IoC)** 提取工具，專門用於從 CTI (Cyber Threat Intelligence) 資料中自動提取各種威脅指標。

**核心引擎**: 基於專業級的 [iocextract](https://github.com/InQuest/iocextract) 庫，由 InQuest 開發維護。

## ✨ 特性

- 🔍 **多格式支援**: PDF, JSON, HTML, TXT, CSV 等
- 🌐 **網頁提取**: 直接從 URL 提取 IoC
- 🎯 **豐富的 IoC 類型**: IP、Domain、URL、Hash、Email、CVE、YARA 規則等
- 🛡️ **專業級 Defang 處理**: 自動識別並還原 defanged IoC (如 `hxxp://`, `example[.]com`)
- 🔓 **Refang 功能**: 自動將混淆的 IoC 還原為標準格式
- 🔬 **智能過濾**: 自動過濾私有 IP 和常見誤報
- ✅ **驗證機制**: 驗證 IoC 的有效性
- 📊 **詳細報告**: 自動生成摘要和統計信息
- 🔄 **VirusTotal 格式**: 輸出可直接用於 VirusTotal 查詢
- ⚙️ **模組化設計**: 清晰的代碼結構，易於擴展

## 📦 支援的 IoC 類型

### 網路指標
- IPv4 地址
- IPv6 地址
- 域名 (Domain/FQDN)
- URL

### 文件指標
- MD5 哈希值
- SHA1 哈希值
- SHA256 哈希值
- SHA512 哈希值

### 其他指標
- Email 地址
- CVE 編號
- YARA 規則
- Windows 文件路徑
- Linux/Unix 文件路徑
- Registry Keys
- Mutex 名稱
- Bitcoin 地址

### 🌟 Defang 支援

**自動識別並處理多種 defang 格式**：

| Defang 格式 | 範例 | 還原後 |
|------------|------|-------|
| URL - [.] | `example[.]com` | `example.com` |
| URL - (.) | `example(.)com` | `example.com` |
| URL - hxxp | `hxxp://bad.com` | `http://bad.com` |
| URL - __ | `http__bad.com` | `http://bad.com` |
| IP - [.] | `192[.]168[.]1[.]1` | `192.168.1.1` |
| Email - [@] | `user[@]domain.com` | `user@domain.com` |
| Email - at | `user at domain.com` | `user@domain.com` |

## 🚀 快速開始

### 安裝依賴

```bash
cd ioc_extractor
pip install -r requirements.txt
```

### 基本使用

```bash
# 從 PDF 提取 IoC
python main.py threat_report.pdf

# 從網頁提取 IoC
python main.py https://example.com/threat-intel

# 指定輸出文件
python main.py report.pdf -o results.json

# 查看所有選項
python main.py --help
```

## 📖 使用範例

### 1. 提取 PDF 中的 IoC

```bash
python main.py /path/to/threat_report.pdf
```

輸出會保存到 `output/threat_report_iocs.json`

### 2. 從網頁提取 IoC

```bash
python main.py https://example.com/security-blog/apt-report
```

### 3. 使用白名單和黑名單

```bash
python main.py report.pdf \
  --whitelist 192.168.1.100 trusted.com \
  --blacklist malicious.com evil.net
```

### 4. 不過濾私有 IP

```bash
python main.py report.pdf --no-filter-private
```

### 5. 跳過驗證（更快但可能包含無效 IoC）

```bash
python main.py report.pdf --no-validate
```

## 📁 專案結構

```
ioc_extractor/
├── main.py                 # CLI 主程式
├── config.yaml            # 配置文件
├── requirements.txt       # 依賴套件
├── parsers/              # 文件解析器模組
│   ├── __init__.py
│   ├── base_parser.py    # 基礎解析器
│   ├── pdf_parser.py     # PDF 解析器
│   ├── json_parser.py    # JSON 解析器
│   ├── html_parser.py    # HTML 解析器
│   └── text_parser.py    # 文本解析器
├── extractors/           # IoC 提取器模組
│   ├── __init__.py
│   └── ioc_extractor.py  # 核心提取邏輯
├── utils/                # 工具模組
│   ├── __init__.py
│   ├── validator.py      # IoC 驗證器
│   ├── filters.py        # IoC 過濾器
│   └── output_formatter.py  # 輸出格式化
└── output/               # 輸出目錄
```

## 🔧 配置

編輯 `config.yaml` 來自定義行為：

```yaml
filtering:
  filter_private_ips: true
  filter_common_false_positives: true
  whitelist:
    - "192.168.1.100"
  blacklist:
    - "example.com"

extraction:
  types:
    ipv4: true
    domain: true
    # ... 其他類型
```

## 📤 輸出格式

輸出的 JSON 包含以下部分：

```json
{
  "metadata": {
    "source_file": "report.pdf",
    "extraction_date": "2025-12-01T10:30:00",
    "total_iocs": 45
  },
  "iocs": {
    "hashes": {
      "md5": [...],
      "sha256": [...]
    },
    "network": {
      "ipv4": [...],
      "domains": [...],
      "urls": [...]
    }
  },
  "virustotal_ready": {
    "hashes": [...],
    "ips": [...],
    "domains": [...]
  },
  "summary": {
    "overview": {...},
    "statistics": {...},
    "top_findings": {...}
  }
}
```

## 🎯 VirusTotal 整合

提取的 IoC 包含 `virustotal_ready` 部分，可以直接用於 VirusTotal 查詢：

```python
import json
import requests

# 讀取提取結果
with open('output/report_iocs.json', 'r') as f:
    data = json.load(f)

# 獲取 VirusTotal 格式的 IoC
vt_iocs = data['virustotal_ready']

# 使用 VirusTotal API 查詢（需要 API key）
for hash_value in vt_iocs['hashes']:
    # 查詢 hash...
    pass
```

## 🔍 模組說明

### Parsers（解析器）
負責從不同格式的文件中提取純文本內容：
- `PDFParser`: 使用 pdfplumber 解析 PDF
- `JSONParser`: 解析 JSON 和 STIX 格式
- `HTMLParser`: 使用 BeautifulSoup 解析網頁
- `TextParser`: 處理純文本文件

### Extractors（提取器）
基於 iocextract 庫的專業級提取引擎：
- 支援 15+ 種 IoC 類型（包括 YARA 規則）
- 自動 defang/refang 處理
- 支援編碼內容提取（hex, base64, URL-encoded）
- 自動去重
- 提供統計信息

### Utils（工具）
- `IOCValidator`: 驗證 IoC 的有效性
- `IOCFilter`: 過濾私有 IP 和誤報
- `OutputFormatter`: 格式化輸出和生成摘要

## 🛠️ 進階用法

### 作為 Python 模組使用

```python
from parsers import PDFParser
from extractors import IOCExtractor
from utils import IOCValidator, IOCFilter

# 解析文件
parser = PDFParser('threat_report.pdf')
content = parser.get_content()

# 提取 IoC
extractor = IOCExtractor()
iocs = extractor.extract_all(content)

# 驗證和過濾
validator = IOCValidator()
iocs = validator.validate_all(iocs)

filter_obj = IOCFilter(filter_private_ips=True)
iocs = filter_obj.filter_all(iocs)

print(iocs)
```

### 自定義提取器

```python
from extractors import IOCExtractor

extractor = IOCExtractor()

# 只提取網路指標
network_iocs = extractor.extract_network_indicators(text)

# 只提取哈希值
hashes = extractor.extract_hashes(text)

# 提取特定類型
ipv4_list = extractor.extract_type(text, 'ipv4')
```

## 📝 注意事項

1. **PDF 解析**: 某些 PDF 可能包含圖片形式的文本，需要 OCR 才能提取
2. **誤報**: 儘管有過濾機制，仍可能出現誤報，建議人工審核
3. **性能**: 大文件可能需要較長處理時間
4. **編碼**: 支援 UTF-8 和 Latin-1 編碼

## 🤝 貢獻

歡迎提交 Issue 和 Pull Request！

## 📄 授權

MIT License

## 🔗 相關資源

- [iocextract GitHub](https://github.com/InQuest/iocextract) - 核心 IoC 提取引擎
- [InQuest](https://inquest.net/) - iocextract 開發者
- [STIX 2.1 規範](https://docs.oasis-open.org/cti/stix/v2.1/)
- [VirusTotal API](https://developers.virustotal.com/)
- [MISP Project](https://www.misp-project.org/)

## 🙏 致謝

本專案使用 [iocextract](https://github.com/InQuest/iocextract) 作為核心 IoC 提取引擎，這是一個由 [InQuest](https://inquest.net/) 開發的專業級開源工具。感謝 InQuest 團隊的出色工作！

## 📧 聯絡

如有問題或建議，請開 Issue 討論。

---

**IoC Extractor** - 讓威脅情報提取變得簡單！
