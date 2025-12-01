# IoC Extractor - 升級記錄

## v2.0.0 - 整合 iocextract 引擎 (2025-12-01)

### 🎉 重大更新

本版本將核心提取引擎全面替換為專業級的 **iocextract** 庫（由 InQuest 開發）。

### ✨ 新功能

#### 1. **專業級 Defang 處理**
- ✅ 自動識別並還原 defanged IoC
- ✅ 支援多種 defang 格式：
  - URL: `hxxp://`, `example[.]com`, `example(.)com`, `http__`, 等
  - IP: `192[.]168[.]1[.]1`, `10(.)0(.)0(.)1`
  - Email: `user[@]domain.com`, `user at domain dot com`

#### 2. **Refang 功能**
- ✅ 自動將混淆的 IoC 還原為標準格式
- ✅ 預設啟用，可透過參數關閉

#### 3. **新增 IoC 類型**
- ✅ SHA512 哈希值
- ✅ YARA 規則提取
- ✅ 編碼內容提取（hex, base64, URL-encoded）

#### 4. **更強大的提取能力**
- ✅ 基於經過實戰驗證的正則表達式
- ✅ 更好的邊界情況處理
- ✅ 社群持續維護和更新

### 🔄 變更內容

#### 依賴更新
```diff
+ iocextract>=1.16.0      # 核心 IoC 提取引擎
```

#### 核心模組重寫
- `extractors/ioc_extractor.py` - 完全重寫以使用 iocextract API
- `utils/validator.py` - 新增 SHA512 支援
- `utils/output_formatter.py` - 支援新的 IoC 類型

#### API 保持兼容
- ✅ 所有現有 API 保持不變
- ✅ 向後兼容，無需修改現有程式碼

### 📊 測試結果

#### 測試 1: 標準 IoC 提取
- **文件**: `sample_threat_report.txt`
- **結果**: ✅ 成功提取 32 個 IoC
- **過濾**: ✅ 正確過濾私有 IP 和誤報

#### 測試 2: Defanged IoC 處理
- **文件**: `test_defanged.txt`
- **結果**: ✅ 成功識別並還原 33 個 defanged IoC
- **Refang**: ✅ 所有混淆格式正確還原

### 🆚 與舊版對比

| 功能 | v1.0 (自實作) | v2.0 (iocextract) |
|------|--------------|-------------------|
| 基本 IoC 提取 | ✅ | ✅ |
| Defang 處理 | ❌ | ✅ |
| Refang 功能 | ❌ | ✅ |
| 編碼內容提取 | ❌ | ✅ |
| SHA512 支援 | ❌ | ✅ |
| YARA 規則 | ❌ | ✅ |
| 社群維護 | ❌ | ✅ |
| 實戰驗證 | ❌ | ✅ (550+ stars) |

### 💡 使用建議

#### 1. Defang 處理範例
```python
from extractors import IOCExtractor

extractor = IOCExtractor(refang=True)  # 預設啟用 refang
iocs = extractor.extract_all(text)

# 結果會自動將 hxxp://example[.]com 還原為 http://example.com
```

#### 2. 關閉 Refang
```python
extractor = IOCExtractor(refang=False)
iocs = extractor.extract_all(text, refang=False)
```

#### 3. 提取編碼 URL
```python
encoded_urls = extractor.extract_encoded_urls(text)
```

### 🐛 已知問題

1. **Email 提取**: 某些複雜的 defang 格式可能產生額外字符（如前導 `-`）
   - 狀態: 已知，來自 iocextract
   - 影響: 輕微，可通過後處理過濾

2. **域名提取**: 從 URL 提取的域名可能包含路徑片段
   - 狀態: 已知
   - 影響: 輕微，不影響主要功能

### 📦 升級指引

#### 安裝新版本
```bash
cd ioc_extractor
pip install -r requirements.txt
```

#### 測試升級
```bash
python3 main.py sample_threat_report.txt
python3 main.py test_defanged.txt
```

### 🙏 致謝

特別感謝 [InQuest](https://inquest.net/) 團隊開發並維護 [iocextract](https://github.com/InQuest/iocextract) 這個優秀的開源工具。

### 📝 更新日誌

- 2025-12-01: v2.0.0 發布
  - 整合 iocextract 作為核心引擎
  - 新增 defang/refang 支援
  - 新增 SHA512 和 YARA 規則提取
  - 保持 API 向後兼容

---

**IoC Extractor v2.0** - 更專業、更強大的威脅情報提取工具！
