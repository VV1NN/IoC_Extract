"""
純文本文件解析器
支援 TXT, MD, CSV 等文本格式
"""

import os
from typing import Dict, Any
from .base_parser import BaseParser


class TextParser(BaseParser):
    """純文本文件解析器"""
    
    def __init__(self, file_path: str):
        super().__init__(file_path)
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"文件不存在: {file_path}")
    
    def parse(self) -> str:
        """
        讀取文本文件內容
        
        Returns:
            str: 文件的文本內容
        """
        try:
            # 嘗試使用 UTF-8 編碼
            with open(self.file_path, 'r', encoding='utf-8') as f:
                return f.read()
        except UnicodeDecodeError:
            # 如果失敗，嘗試其他編碼
            try:
                with open(self.file_path, 'r', encoding='latin-1') as f:
                    return f.read()
            except Exception as e:
                raise Exception(f"無法讀取文件（編碼問題）: {str(e)}")
        except Exception as e:
            raise Exception(f"讀取文本文件時發生錯誤: {str(e)}")
    
    def extract_metadata(self) -> Dict[str, Any]:
        """
        提取文本文件元數據
        
        Returns:
            Dict[str, Any]: 文件元數據
        """
        metadata = {
            'file_name': os.path.basename(self.file_path),
            'file_size': os.path.getsize(self.file_path),
            'file_type': 'Text'
        }
        
        # 檢測文件擴展名
        _, ext = os.path.splitext(self.file_path)
        metadata['extension'] = ext.lower()
        
        try:
            content = self.get_content()
            metadata['line_count'] = len(content.splitlines())
            metadata['char_count'] = len(content)
            metadata['word_count'] = len(content.split())
        except Exception as e:
            metadata['error'] = str(e)
        
        return metadata
