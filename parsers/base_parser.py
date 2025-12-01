"""
基礎解析器類別
所有具體解析器都繼承自此類
"""

from abc import ABC, abstractmethod
from typing import Dict, Any


class BaseParser(ABC):
    """所有文件解析器的抽象基類"""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.content = None
        self.metadata = {}
    
    @abstractmethod
    def parse(self) -> str:
        """
        解析文件並返回純文本內容
        
        Returns:
            str: 提取的純文本內容
        """
        pass
    
    @abstractmethod
    def extract_metadata(self) -> Dict[str, Any]:
        """
        提取文件元數據
        
        Returns:
            Dict[str, Any]: 文件元數據
        """
        pass
    
    def get_content(self) -> str:
        """獲取已解析的內容"""
        if self.content is None:
            self.content = self.parse()
        return self.content
    
    def get_metadata(self) -> Dict[str, Any]:
        """獲取文件元數據"""
        if not self.metadata:
            self.metadata = self.extract_metadata()
        return self.metadata
