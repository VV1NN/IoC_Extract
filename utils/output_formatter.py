"""
輸出格式化器
生成 JSON 輸出和摘要報告
"""

import json
from datetime import datetime
from typing import Dict, List, Any
from pathlib import Path


class OutputFormatter:
    """輸出格式化器類"""
    
    def __init__(self, source_file: str):
        """
        初始化格式化器
        
        Args:
            source_file: 源文件路徑
        """
        self.source_file = source_file
        self.extraction_date = datetime.now().isoformat()
    
    def format_for_virustotal(self, iocs: Dict[str, List[str]]) -> Dict[str, List[str]]:
        """
        格式化為 VirusTotal 可接受的格式
        
        Args:
            iocs: IoC 字典
        
        Returns:
            Dict[str, List[str]]: VirusTotal 格式的 IoC
        """
        vt_ready = {}
        
        # 合併所有哈希值（包括 SHA512）
        hashes = []
        for hash_type in ['md5', 'sha1', 'sha256', 'sha512']:
            if hash_type in iocs:
                hashes.extend(iocs[hash_type])
        if hashes:
            vt_ready['hashes'] = hashes
        
        # IP 地址
        ips = []
        if 'ipv4' in iocs:
            ips.extend(iocs['ipv4'])
        if 'ipv6' in iocs:
            ips.extend(iocs['ipv6'])
        if ips:
            vt_ready['ips'] = ips
        
        # 域名
        if 'domain' in iocs:
            vt_ready['domains'] = iocs['domain']
        
        # URL
        if 'url' in iocs:
            vt_ready['urls'] = iocs['url']
        
        return vt_ready
    
    def generate_summary(self, iocs: Dict[str, List[str]], 
                        metadata: Dict[str, Any]) -> Dict[str, Any]:
        """
        生成摘要報告
        
        Args:
            iocs: IoC 字典
            metadata: 文件元數據
        
        Returns:
            Dict[str, Any]: 摘要信息
        """
        summary = {
            'overview': {
                'source_file': self.source_file,
                'file_type': metadata.get('file_type', 'Unknown'),
                'extraction_date': self.extraction_date,
                'total_iocs_found': sum(len(v) for v in iocs.values())
            },
            'statistics': {},
            'top_findings': {}
        }
        
        # 統計各類 IoC 數量
        for ioc_type, values in iocs.items():
            summary['statistics'][ioc_type] = len(values)
        
        # 顯示前 5 個最重要的發現
        if 'sha256' in iocs and iocs['sha256']:
            summary['top_findings']['file_hashes'] = iocs['sha256'][:5]
        
        if 'ipv4' in iocs and iocs['ipv4']:
            summary['top_findings']['ip_addresses'] = iocs['ipv4'][:5]
        
        if 'domain' in iocs and iocs['domain']:
            summary['top_findings']['domains'] = iocs['domain'][:5]
        
        if 'cve' in iocs and iocs['cve']:
            summary['top_findings']['vulnerabilities'] = iocs['cve']
        
        return summary
    
    def format_output(self, iocs: Dict[str, List[str]], 
                     metadata: Dict[str, Any]) -> Dict[str, Any]:
        """
        格式化完整輸出
        
        Args:
            iocs: IoC 字典
            metadata: 文件元數據
        
        Returns:
            Dict[str, Any]: 完整的輸出結構
        """
        # 分類 IoC
        categorized_iocs = {
            'hashes': {},
            'network': {},
            'email': [],
            'vulnerabilities': [],
            'file_indicators': {},
            'other': {}
        }
        
        # 哈希值（包括 SHA512）
        for hash_type in ['md5', 'sha1', 'sha256', 'sha512']:
            if hash_type in iocs:
                categorized_iocs['hashes'][hash_type] = iocs[hash_type]
        
        # 網路指標
        for net_type in ['ipv4', 'ipv6', 'domain', 'url']:
            if net_type in iocs:
                categorized_iocs['network'][net_type] = iocs[net_type]
        
        # Email
        if 'email' in iocs:
            categorized_iocs['email'] = iocs['email']
        
        # CVE
        if 'cve' in iocs:
            categorized_iocs['vulnerabilities'] = iocs['cve']
        
        # 文件指標
        for file_type in ['windows_path', 'unix_path', 'registry', 'mutex']:
            if file_type in iocs:
                categorized_iocs['file_indicators'][file_type] = iocs[file_type]
        
        # 其他（包括 YARA 規則）
        for ioc_type in ['bitcoin', 'yara']:
            if ioc_type in iocs:
                categorized_iocs['other'][ioc_type] = iocs[ioc_type]
        
        # 移除空的分類
        categorized_iocs = {k: v for k, v in categorized_iocs.items() 
                           if v and (isinstance(v, dict) and any(v.values()) or isinstance(v, list))}
        
        # 生成完整輸出
        output = {
            'metadata': {
                'source_file': self.source_file,
                'file_metadata': metadata,
                'extraction_date': self.extraction_date,
                'total_iocs': sum(len(v) if isinstance(v, list) else sum(len(vv) for vv in v.values()) 
                                 for v in categorized_iocs.values())
            },
            'iocs': categorized_iocs,
            'virustotal_ready': self.format_for_virustotal(iocs),
            'summary': self.generate_summary(iocs, metadata)
        }
        
        return output
    
    def save_to_file(self, output: Dict[str, Any], output_path: str) -> str:
        """
        保存輸出到文件
        
        Args:
            output: 輸出數據
            output_path: 輸出文件路徑
        
        Returns:
            str: 保存的文件路徑
        """
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
        
        return str(output_file)
    
    def print_summary(self, summary: Dict[str, Any]) -> None:
        """
        打印摘要到控制台
        
        Args:
            summary: 摘要信息
        """
        print("\n" + "="*60)
        print("IoC 提取摘要報告")
        print("="*60)
        
        overview = summary['overview']
        print(f"\n源文件: {overview['source_file']}")
        print(f"文件類型: {overview['file_type']}")
        print(f"提取時間: {overview['extraction_date']}")
        print(f"總共發現 IoC: {overview['total_iocs_found']} 個")
        
        print("\n統計信息:")
        print("-" * 60)
        for ioc_type, count in summary['statistics'].items():
            print(f"  {ioc_type:20s}: {count:5d} 個")
        
        if summary.get('top_findings'):
            print("\n重要發現（前 5 項）:")
            print("-" * 60)
            for category, items in summary['top_findings'].items():
                print(f"\n  {category}:")
                for item in items:
                    print(f"    - {item}")
        
        print("\n" + "="*60 + "\n")
