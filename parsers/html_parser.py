"""
HTML/網頁解析器
使用 BeautifulSoup 提取網頁內容
"""

import os
from typing import Dict, Any
from .base_parser import BaseParser

try:
    from bs4 import BeautifulSoup
    import requests
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False


class HTMLParser(BaseParser):
    """HTML 文件解析器"""
    
    def __init__(self, file_path: str):
        if not BS4_AVAILABLE:
            raise ImportError("需要安裝 beautifulsoup4 和 requests: pip install beautifulsoup4 requests")
        
        super().__init__(file_path)
        self.is_url = file_path.startswith(('http://', 'https://'))
        
        if not self.is_url and not os.path.exists(file_path):
            raise FileNotFoundError(f"文件不存在: {file_path}")
    
    def parse(self) -> str:
        """
        從 HTML 提取文本內容
        
        Returns:
            str: HTML 的純文本內容
        """
        try:
            if self.is_url:
                response = requests.get(self.file_path, timeout=30)
                response.raise_for_status()
                html_content = response.text
            else:
                with open(self.file_path, 'r', encoding='utf-8') as f:
                    html_content = f.read()
            
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # 移除 script 和 style 標籤
            for script in soup(["script", "style"]):
                script.decompose()
            
            # 提取純文本
            text = soup.get_text(separator='\n')
            
            # 清理空白行
            lines = [line.strip() for line in text.splitlines()]
            text = '\n'.join(line for line in lines if line)
            
            return text
        
        except requests.RequestException as e:
            raise Exception(f"獲取網頁時發生錯誤: {str(e)}")
        except Exception as e:
            raise Exception(f"解析 HTML 時發生錯誤: {str(e)}")
    
    def extract_metadata(self) -> Dict[str, Any]:
        """
        提取 HTML 元數據
        
        Returns:
            Dict[str, Any]: HTML 元數據
        """
        metadata = {
            'file_path': self.file_path,
            'file_type': 'HTML',
            'is_url': self.is_url
        }
        
        try:
            if self.is_url:
                response = requests.get(self.file_path, timeout=30)
                html_content = response.text
                metadata['status_code'] = response.status_code
                metadata['content_type'] = response.headers.get('content-type', 'unknown')
            else:
                with open(self.file_path, 'r', encoding='utf-8') as f:
                    html_content = f.read()
                metadata['file_name'] = os.path.basename(self.file_path)
                metadata['file_size'] = os.path.getsize(self.file_path)
            
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # 提取標題
            title = soup.find('title')
            if title:
                metadata['title'] = title.string
            
            # 提取 meta 標籤
            meta_tags = {}
            for meta in soup.find_all('meta'):
                name = meta.get('name') or meta.get('property')
                content = meta.get('content')
                if name and content:
                    meta_tags[name] = content
            
            if meta_tags:
                metadata['meta_tags'] = meta_tags
        
        except Exception as e:
            metadata['error'] = str(e)
        
        return metadata
