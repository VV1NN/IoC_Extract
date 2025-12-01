"""
IoC 驗證器
驗證提取的 IoC 是否有效
"""

import re
import ipaddress
from typing import List, Dict
from urllib.parse import urlparse


class IOCValidator:
    """IoC 驗證器類"""
    
    @staticmethod
    def validate_ipv4(ip: str) -> bool:
        """
        驗證 IPv4 地址是否有效
        
        Args:
            ip: IPv4 地址字符串
        
        Returns:
            bool: 是否有效
        """
        try:
            ipaddress.IPv4Address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def validate_ipv6(ip: str) -> bool:
        """
        驗證 IPv6 地址是否有效
        
        Args:
            ip: IPv6 地址字符串
        
        Returns:
            bool: 是否有效
        """
        try:
            ipaddress.IPv6Address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def validate_domain(domain: str) -> bool:
        """
        驗證域名是否有效
        
        Args:
            domain: 域名字符串
        
        Returns:
            bool: 是否有效
        """
        # 基本的域名格式檢查
        if not domain or len(domain) > 253:
            return False
        
        # 檢查是否包含有效字符
        if not re.match(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$', domain):
            return False
        
        # 檢查每個部分的長度
        labels = domain.split('.')
        for label in labels:
            if len(label) > 63:
                return False
        
        return True
    
    @staticmethod
    def validate_url(url: str) -> bool:
        """
        驗證 URL 是否有效
        
        Args:
            url: URL 字符串
        
        Returns:
            bool: 是否有效
        """
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc])
        except Exception:
            return False
    
    @staticmethod
    def validate_hash(hash_value: str, hash_type: str) -> bool:
        """
        驗證哈希值是否有效
        
        Args:
            hash_value: 哈希值字符串
            hash_type: 哈希類型（md5, sha1, sha256, sha512）
        
        Returns:
            bool: 是否有效
        """
        hash_lengths = {
            'md5': 32,
            'sha1': 40,
            'sha256': 64,
            'sha512': 128
        }
        
        if hash_type not in hash_lengths:
            return False
        
        expected_length = hash_lengths[hash_type]
        
        # 檢查長度和字符
        if len(hash_value) != expected_length:
            return False
        
        if not re.match(r'^[a-fA-F0-9]+$', hash_value):
            return False
        
        return True
    
    @staticmethod
    def validate_email(email: str) -> bool:
        """
        驗證 Email 地址是否有效
        
        Args:
            email: Email 地址字符串
        
        Returns:
            bool: 是否有效
        """
        # 簡單的 email 格式檢查
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return bool(re.match(pattern, email))
    
    @staticmethod
    def validate_cve(cve: str) -> bool:
        """
        驗證 CVE 編號是否有效
        
        Args:
            cve: CVE 編號字符串
        
        Returns:
            bool: 是否有效
        """
        pattern = r'^CVE-\d{4}-\d{4,7}$'
        return bool(re.match(pattern, cve, re.IGNORECASE))
    
    @staticmethod
    def validate_all(iocs: Dict[str, List[str]]) -> Dict[str, List[str]]:
        """
        驗證所有 IoC
        
        Args:
            iocs: IoC 字典
        
        Returns:
            Dict[str, List[str]]: 驗證後的有效 IoC 字典
        """
        validated = {}
        validator = IOCValidator()
        
        validation_map = {
            'ipv4': validator.validate_ipv4,
            'ipv6': validator.validate_ipv6,
            'domain': validator.validate_domain,
            'url': validator.validate_url,
            'email': validator.validate_email,
            'cve': validator.validate_cve,
        }
        
        for ioc_type, values in iocs.items():
            if ioc_type in validation_map:
                validated[ioc_type] = [
                    val for val in values 
                    if validation_map[ioc_type](val)
                ]
            elif ioc_type in ['md5', 'sha1', 'sha256', 'sha512']:
                validated[ioc_type] = [
                    val for val in values 
                    if validator.validate_hash(val, ioc_type)
                ]
            else:
                # 對於其他類型（如 yara），不進行驗證直接通過
                validated[ioc_type] = values
        
        return validated
