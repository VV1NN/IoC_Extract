"""
JSON 文件解析器
支援 STIX 和通用 JSON 格式
"""

import os
import json
from typing import Dict, Any
from .base_parser import BaseParser


class JSONParser(BaseParser):
    """JSON 文件解析器"""
    
    def __init__(self, file_path: str):
        super().__init__(file_path)
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"文件不存在: {file_path}")
        
        if not file_path.lower().endswith('.json'):
            raise ValueError(f"不是 JSON 文件: {file_path}")
    
    def parse(self) -> str:
        """
        從 JSON 提取文本內容
        遞迴遍歷所有值並轉換為字符串
        
        Returns:
            str: JSON 內容的字符串表示
        """
        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # 遞迴提取所有文本值
            text_values = self._extract_text_values(data)
            return "\n".join(text_values)
        
        except json.JSONDecodeError as e:
            raise Exception(f"JSON 解析錯誤: {str(e)}")
        except Exception as e:
            raise Exception(f"讀取 JSON 時發生錯誤: {str(e)}")
    
    def _extract_text_values(self, obj: Any, prefix: str = "") -> list:
        """
        遞迴提取 JSON 中的所有文本值
        
        Args:
            obj: JSON 對象
            prefix: 鍵前綴（用於追踪路徑）
        
        Returns:
            list: 文本值列表
        """
        values = []
        
        if isinstance(obj, dict):
            for key, value in obj.items():
                new_prefix = f"{prefix}.{key}" if prefix else key
                values.extend(self._extract_text_values(value, new_prefix))
        
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                new_prefix = f"{prefix}[{i}]"
                values.extend(self._extract_text_values(item, new_prefix))
        
        elif isinstance(obj, (str, int, float, bool)):
            values.append(str(obj))
        
        return values
    
    def extract_metadata(self) -> Dict[str, Any]:
        """
        提取 JSON 元數據
        
        Returns:
            Dict[str, Any]: JSON 元數據
        """
        metadata = {
            'file_name': os.path.basename(self.file_path),
            'file_size': os.path.getsize(self.file_path),
            'file_type': 'JSON'
        }
        
        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # 檢測 STIX 格式
            if isinstance(data, dict):
                if 'type' in data and 'spec_version' in data:
                    metadata['format'] = 'STIX'
                    metadata['stix_version'] = data.get('spec_version')
                    metadata['stix_type'] = data.get('type')
                else:
                    metadata['format'] = 'Generic JSON'
                    metadata['top_level_keys'] = list(data.keys())
            
        except Exception as e:
            metadata['error'] = str(e)
        
        return metadata
