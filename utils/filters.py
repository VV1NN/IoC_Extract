"""
IoC 過濾器
過濾誤報和不需要的 IoC
"""

from typing import List, Dict, Set
import ipaddress


class IOCFilter:
    """IoC 過濾器類"""
    
    # 常見的私有 IP 範圍和保留地址（會被過濾）
    PRIVATE_IP_RANGES = [
        '0.0.0.0/8',
        '10.0.0.0/8',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '224.0.0.0/4',
        '240.0.0.0/4',
    ]
    
    # 常見的誤報域名（示例域名、文檔域名等）
    COMMON_FALSE_POSITIVE_DOMAINS = {
        'example.com',
        'example.org',
        'example.net',
        'localhost',
        'test.com',
        'sample.com',
        'domain.com',
        'website.com',
    }
    
    # 常見的頂級域名白名單（通常不是惡意的）
    WHITELISTED_TLDS = {
        'microsoft.com',
        'windows.com',
        'apple.com',
        'google.com',
        'github.com',
        'stackoverflow.com',
    }
    
    # 常見的無害文件路徑關鍵字
    BENIGN_PATH_KEYWORDS = {
        'program files',
        'windows\\system32',
        'python',
        'temp\\tmp',
    }
    
    def __init__(self, custom_whitelist: List[str] = None, 
                 custom_blacklist: List[str] = None,
                 filter_private_ips: bool = True,
                 filter_common_fps: bool = True):
        """
        初始化過濾器
        
        Args:
            custom_whitelist: 自定義白名單
            custom_blacklist: 自定義黑名單
            filter_private_ips: 是否過濾私有 IP
            filter_common_fps: 是否過濾常見誤報
        """
        self.custom_whitelist = set(custom_whitelist or [])
        self.custom_blacklist = set(custom_blacklist or [])
        self.filter_private_ips = filter_private_ips
        self.filter_common_fps = filter_common_fps
    
    def is_private_ip(self, ip: str) -> bool:
        """
        檢查是否為私有或保留 IP 地址
        
        Args:
            ip: IP 地址字符串
        
        Returns:
            bool: 是否為私有 IP
        """
        try:
            ip_obj = ipaddress.ip_address(ip)
            
            # 檢查是否在私有範圍內
            for cidr in self.PRIVATE_IP_RANGES:
                if ip_obj in ipaddress.ip_network(cidr):
                    return True
            
            return False
        except ValueError:
            return False
    
    def is_false_positive_domain(self, domain: str) -> bool:
        """
        檢查是否為常見誤報域名
        
        Args:
            domain: 域名字符串
        
        Returns:
            bool: 是否為誤報
        """
        domain_lower = domain.lower()
        
        # 檢查是否在誤報列表中
        if domain_lower in self.COMMON_FALSE_POSITIVE_DOMAINS:
            return True
        
        # 檢查是否在白名單中
        for whitelist_domain in self.WHITELISTED_TLDS:
            if domain_lower.endswith(whitelist_domain):
                return True
        
        return False
    
    def filter_ipv4(self, ips: List[str]) -> List[str]:
        """
        過濾 IPv4 地址列表
        
        Args:
            ips: IP 地址列表
        
        Returns:
            List[str]: 過濾後的 IP 列表
        """
        filtered = []
        
        for ip in ips:
            # 檢查黑名單
            if ip in self.custom_blacklist:
                continue
            
            # 檢查白名單（白名單優先）
            if ip in self.custom_whitelist:
                filtered.append(ip)
                continue
            
            # 過濾私有 IP
            if self.filter_private_ips and self.is_private_ip(ip):
                continue
            
            filtered.append(ip)
        
        return filtered
    
    def filter_domains(self, domains: List[str]) -> List[str]:
        """
        過濾域名列表
        
        Args:
            domains: 域名列表
        
        Returns:
            List[str]: 過濾後的域名列表
        """
        filtered = []
        
        for domain in domains:
            domain_lower = domain.lower()
            
            # 檢查黑名單
            if domain_lower in self.custom_blacklist:
                continue
            
            # 檢查白名單
            if domain_lower in self.custom_whitelist:
                filtered.append(domain)
                continue
            
            # 過濾常見誤報
            if self.filter_common_fps and self.is_false_positive_domain(domain):
                continue
            
            filtered.append(domain)
        
        return filtered
    
    def filter_urls(self, urls: List[str]) -> List[str]:
        """
        過濾 URL 列表
        
        Args:
            urls: URL 列表
        
        Returns:
            List[str]: 過濾後的 URL 列表
        """
        filtered = []
        
        for url in urls:
            url_lower = url.lower()
            
            # 檢查黑名單
            if url_lower in self.custom_blacklist:
                continue
            
            # 檢查白名單
            if url_lower in self.custom_whitelist:
                filtered.append(url)
                continue
            
            # 過濾常見的示例 URL
            if self.filter_common_fps:
                if any(fp in url_lower for fp in ['example.com', 'sample.com', 'test.com']):
                    continue
            
            filtered.append(url)
        
        return filtered
    
    def filter_all(self, iocs: Dict[str, List[str]]) -> Dict[str, List[str]]:
        """
        過濾所有 IoC
        
        Args:
            iocs: IoC 字典
        
        Returns:
            Dict[str, List[str]]: 過濾後的 IoC 字典
        """
        filtered = {}
        
        for ioc_type, values in iocs.items():
            if ioc_type == 'ipv4':
                filtered[ioc_type] = self.filter_ipv4(values)
            elif ioc_type == 'domain':
                filtered[ioc_type] = self.filter_domains(values)
            elif ioc_type == 'url':
                filtered[ioc_type] = self.filter_urls(values)
            else:
                # 其他類型直接通過
                filtered[ioc_type] = values
        
        # 移除空列表
        filtered = {k: v for k, v in filtered.items() if v}
        
        return filtered
    
    def add_to_whitelist(self, items: List[str]) -> None:
        """添加項目到白名單"""
        self.custom_whitelist.update(items)
    
    def add_to_blacklist(self, items: List[str]) -> None:
        """添加項目到黑名單"""
        self.custom_blacklist.update(items)
