"""
PDF 文件解析器
使用 pdfplumber 提取 PDF 內容
"""

import os
from typing import Dict, Any
from .base_parser import BaseParser

try:
    import pdfplumber
    PDFPLUMBER_AVAILABLE = True
except ImportError:
    PDFPLUMBER_AVAILABLE = False


class PDFParser(BaseParser):
    """PDF 文件解析器"""
    
    def __init__(self, file_path: str):
        if not PDFPLUMBER_AVAILABLE:
            raise ImportError("需要安裝 pdfplumber: pip install pdfplumber")
        
        super().__init__(file_path)
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"文件不存在: {file_path}")
        
        if not file_path.lower().endswith('.pdf'):
            raise ValueError(f"不是 PDF 文件: {file_path}")
    
    def parse(self) -> str:
        """
        從 PDF 提取文本內容
        
        Returns:
            str: PDF 的純文本內容
        """
        text_content = []
        
        try:
            with pdfplumber.open(self.file_path) as pdf:
                for page_num, page in enumerate(pdf.pages, 1):
                    text = page.extract_text()
                    if text:
                        text_content.append(f"--- Page {page_num} ---\n{text}")
        except Exception as e:
            raise Exception(f"解析 PDF 時發生錯誤: {str(e)}")
        
        return "\n\n".join(text_content)
    
    def extract_metadata(self) -> Dict[str, Any]:
        """
        提取 PDF 元數據
        
        Returns:
            Dict[str, Any]: PDF 元數據
        """
        metadata = {
            'file_name': os.path.basename(self.file_path),
            'file_size': os.path.getsize(self.file_path),
            'file_type': 'PDF'
        }
        
        try:
            with pdfplumber.open(self.file_path) as pdf:
                metadata['page_count'] = len(pdf.pages)
                metadata['pdf_metadata'] = pdf.metadata or {}
        except Exception as e:
            metadata['error'] = str(e)
        
        return metadata
