"""
IoC 提取器模組
使用 iocextract 庫進行專業級的 IoC 提取，支援 defang/refang 處理
"""

import re
from typing import Dict, List, Optional
from collections import defaultdict

try:
    import iocextract
    IOCEXTRACT_AVAILABLE = True
except ImportError:
    IOCEXTRACT_AVAILABLE = False
    print("警告: iocextract 未安裝，請執行: pip install iocextract")


class IOCExtractor:
    """
    IoC 提取器 - 基於 iocextract 庫
    
    支援提取：
    - 網路指標：IPv4, IPv6, Domain, URL (支援 defang 格式)
    - 文件哈希：MD5, SHA1, SHA256, SHA512
    - 其他：Email, CVE, YARA 規則等
    - 自定義正則：Registry Keys, Mutex, Bitcoin 地址等
    """
    
    # 自定義正則表達式（iocextract 不支援的類型）
    CUSTOM_PATTERNS = {
        # Windows 文件路徑
        'windows_path': r'\b[a-zA-Z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*\b',
        
        # Linux/Unix 文件路徑
        'unix_path': r'\b/(?:[^/\s\0]+/)*[^/\s\0]+\b',
        
        # Registry 鍵
        'registry': r'\b(?:HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU|HKEY_CLASSES_ROOT|HKCR|HKEY_USERS|HKU|HKEY_CURRENT_CONFIG|HKCC)\\[^\s]+\b',
        
        # Bitcoin 地址
        'bitcoin': r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|bc1[a-z0-9]{39,59}\b',
        
        # Mutex 名稱
        'mutex': r'\b(?:Global\\|Local\\)[a-zA-Z0-9_\-]+\b',
        
        # CVE 編號（加強版）
        'cve': r'\bCVE-\d{4}-\d{4,7}\b',
    }
    
    def __init__(self, refang: bool = True):
        """
        初始化 IoC 提取器
        
        Args:
            refang: 是否自動還原 defanged IoC（預設為 True）
        """
        if not IOCEXTRACT_AVAILABLE:
            raise ImportError("需要安裝 iocextract: pip install iocextract")
        
        self.refang = refang
        
        # 編譯自定義正則表達式
        self.compiled_custom_patterns = {
            name: re.compile(pattern, re.IGNORECASE if name == 'cve' else 0)
            for name, pattern in self.CUSTOM_PATTERNS.items()
        }
    
    def extract_all(self, text: str, refang: Optional[bool] = None) -> Dict[str, List[str]]:
        """
        從文本中提取所有類型的 IoC
        
        Args:
            text: 要分析的文本內容
            refang: 是否還原 defanged IoC（None 則使用初始化設定）
        
        Returns:
            Dict[str, List[str]]: 按類型分類的 IoC 字典
        """
        if refang is None:
            refang = self.refang
        
        iocs = defaultdict(list)
        
        # 使用 iocextract 提取標準 IoC
        # IPv4
        ipv4s = list(iocextract.extract_ipv4s(text, refang=refang))
        if ipv4s:
            iocs['ipv4'] = list(set(ipv4s))
        
        # IPv6
        ipv6s = list(iocextract.extract_ipv6s(text))
        if ipv6s:
            iocs['ipv6'] = list(set(ipv6s))
        
        # URLs
        urls = list(iocextract.extract_urls(text, refang=refang))
        if urls:
            iocs['url'] = list(set(urls))
        
        # Emails
        emails = list(iocextract.extract_emails(text, refang=refang))
        if emails:
            iocs['email'] = list(set(emails))
        
        # 哈希值
        hashes = list(iocextract.extract_hashes(text))
        if hashes:
            # 根據長度分類哈希
            for h in set(hashes):
                h_lower = h.lower()
                if len(h) == 32:
                    iocs['md5'].append(h_lower)
                elif len(h) == 40:
                    iocs['sha1'].append(h_lower)
                elif len(h) == 64:
                    iocs['sha256'].append(h_lower)
                elif len(h) == 128:
                    iocs['sha512'].append(h_lower)
        
        # YARA 規則
        yara_rules = list(iocextract.extract_yara_rules(text))
        if yara_rules:
            iocs['yara'] = list(set(yara_rules))
        
        # 使用自定義正則提取其他類型
        for ioc_type, pattern in self.compiled_custom_patterns.items():
            matches = pattern.findall(text)
            if matches:
                iocs[ioc_type] = list(set(matches))
        
        # 從 URL 中提取域名（去重）
        if 'url' in iocs:
            domains = []
            for url in iocs['url']:
                # 簡單提取域名
                domain_match = re.search(r'://([^/:\s]+)', url)
                if domain_match:
                    domains.append(domain_match.group(1))
            if domains:
                iocs['domain'] = list(set(domains))
        
        return dict(iocs)
    
    def extract_type(self, text: str, ioc_type: str, refang: Optional[bool] = None) -> List[str]:
        """
        從文本中提取特定類型的 IoC
        
        Args:
            text: 要分析的文本內容
            ioc_type: IoC 類型
            refang: 是否還原 defanged IoC
        
        Returns:
            List[str]: 提取的 IoC 列表
        """
        if refang is None:
            refang = self.refang
        
        # iocextract 支援的類型
        if ioc_type == 'ipv4':
            return list(set(iocextract.extract_ipv4s(text, refang=refang)))
        elif ioc_type == 'ipv6':
            return list(set(iocextract.extract_ipv6s(text)))
        elif ioc_type == 'url':
            return list(set(iocextract.extract_urls(text, refang=refang)))
        elif ioc_type == 'email':
            return list(set(iocextract.extract_emails(text, refang=refang)))
        elif ioc_type in ['md5', 'sha1', 'sha256', 'sha512']:
            hashes = list(iocextract.extract_hashes(text))
            length_map = {'md5': 32, 'sha1': 40, 'sha256': 64, 'sha512': 128}
            target_length = length_map[ioc_type]
            return list(set(h.lower() for h in hashes if len(h) == target_length))
        elif ioc_type == 'yara':
            return list(set(iocextract.extract_yara_rules(text)))
        
        # 自定義正則類型
        elif ioc_type in self.compiled_custom_patterns:
            pattern = self.compiled_custom_patterns[ioc_type]
            matches = pattern.findall(text)
            return list(set(matches))
        
        else:
            raise ValueError(f"不支援的 IoC 類型: {ioc_type}")
    
    def extract_hashes(self, text: str) -> Dict[str, List[str]]:
        """
        提取所有哈希值
        
        Args:
            text: 要分析的文本內容
        
        Returns:
            Dict[str, List[str]]: 按哈希類型分類的字典
        """
        hashes = defaultdict(list)
        all_hashes = list(iocextract.extract_hashes(text))
        
        for h in set(all_hashes):
            h_lower = h.lower()
            if len(h) == 32:
                hashes['md5'].append(h_lower)
            elif len(h) == 40:
                hashes['sha1'].append(h_lower)
            elif len(h) == 64:
                hashes['sha256'].append(h_lower)
            elif len(h) == 128:
                hashes['sha512'].append(h_lower)
        
        return dict(hashes)
    
    def extract_network_indicators(self, text: str, refang: Optional[bool] = None) -> Dict[str, List[str]]:
        """
        提取網路相關的 IoC（IP、Domain、URL）
        
        Args:
            text: 要分析的文本內容
            refang: 是否還原 defanged IoC
        
        Returns:
            Dict[str, List[str]]: 網路 IoC 字典
        """
        if refang is None:
            refang = self.refang
        
        network_iocs = {}
        
        # IPv4
        ipv4s = list(iocextract.extract_ipv4s(text, refang=refang))
        if ipv4s:
            network_iocs['ipv4'] = list(set(ipv4s))
        
        # IPv6
        ipv6s = list(iocextract.extract_ipv6s(text))
        if ipv6s:
            network_iocs['ipv6'] = list(set(ipv6s))
        
        # URLs
        urls = list(iocextract.extract_urls(text, refang=refang))
        if urls:
            network_iocs['url'] = list(set(urls))
            
            # 從 URL 提取域名
            domains = []
            for url in urls:
                domain_match = re.search(r'://([^/:\s]+)', url)
                if domain_match:
                    domains.append(domain_match.group(1))
            if domains:
                network_iocs['domain'] = list(set(domains))
        
        return network_iocs
    
    def get_statistics(self, iocs: Dict[str, List[str]]) -> Dict[str, int]:
        """
        計算 IoC 統計信息
        
        Args:
            iocs: IoC 字典
        
        Returns:
            Dict[str, int]: 各類型 IoC 的數量統計
        """
        stats = {ioc_type: len(values) for ioc_type, values in iocs.items()}
        stats['total'] = sum(stats.values())
        return stats
    
    def extract_encoded_urls(self, text: str) -> List[str]:
        """
        提取編碼的 URL（hex, base64, url-encoded）
        
        Args:
            text: 要分析的文本內容
        
        Returns:
            List[str]: 提取的 URL 列表
        """
        urls = []
        
        # Hex 編碼
        urls.extend(iocextract.extract_encoded_urls(text, refang=self.refang))
        
        return list(set(urls))
