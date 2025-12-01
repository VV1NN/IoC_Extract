#!/usr/bin/env python3
"""
IoC Extractor - CTI 資料中的 IoC 提取工具
支援多種格式：PDF, JSON, HTML, TXT 等
"""

import sys
import argparse
from pathlib import Path

# 添加項目根目錄到 Python 路徑
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from parsers import PDFParser, JSONParser, HTMLParser, TextParser
from extractors import IOCExtractor
from utils import IOCValidator, IOCFilter, OutputFormatter


class IOCExtractorCLI:
    """IoC 提取器命令行介面"""
    
    def __init__(self):
        self.parser = None
        self.extractor = IOCExtractor()
        self.validator = IOCValidator()
        self.filter = None
    
    def get_parser_for_file(self, file_path: str):
        """
        根據文件類型獲取適當的解析器
        
        Args:
            file_path: 文件路徑
        
        Returns:
            適當的解析器實例
        """
        file_path_lower = file_path.lower()
        
        # 檢查是否為 URL
        if file_path.startswith(('http://', 'https://')):
            return HTMLParser(file_path)
        
        # 根據副檔名選擇解析器
        if file_path_lower.endswith('.pdf'):
            return PDFParser(file_path)
        elif file_path_lower.endswith('.json'):
            return JSONParser(file_path)
        elif file_path_lower.endswith(('.html', '.htm')):
            return HTMLParser(file_path)
        elif file_path_lower.endswith(('.txt', '.md', '.csv', '.log')):
            return TextParser(file_path)
        else:
            # 默認使用文本解析器
            print(f"警告: 未知的文件類型，嘗試使用文本解析器")
            return TextParser(file_path)
    
    def process_file(self, file_path: str, 
                     filter_private: bool = True,
                     filter_fps: bool = True,
                     validate: bool = True,
                     output_file: str = None,
                     whitelist: list = None,
                     blacklist: list = None) -> dict:
        """
        處理單個文件並提取 IoC
        
        Args:
            file_path: 文件路徑或 URL
            filter_private: 是否過濾私有 IP
            filter_fps: 是否過濾常見誤報
            validate: 是否驗證 IoC
            output_file: 輸出文件路徑
            whitelist: 白名單列表
            blacklist: 黑名單列表
        
        Returns:
            dict: 提取結果
        """
        print(f"\n處理文件: {file_path}")
        print("-" * 60)
        
        try:
            # 1. 解析文件
            print("步驟 1/5: 解析文件...")
            parser = self.get_parser_for_file(file_path)
            content = parser.get_content()
            metadata = parser.get_metadata()
            print(f"✓ 成功解析文件 ({len(content)} 字符)")
            
            # 2. 提取 IoC
            print("\n步驟 2/5: 提取 IoC...")
            iocs = self.extractor.extract_all(content)
            total_before = sum(len(v) for v in iocs.values())
            print(f"✓ 提取到 {total_before} 個潛在 IoC")
            
            # 3. 驗證 IoC
            if validate:
                print("\n步驟 3/5: 驗證 IoC...")
                iocs = self.validator.validate_all(iocs)
                total_after_validation = sum(len(v) for v in iocs.values())
                print(f"✓ 驗證完成，保留 {total_after_validation} 個有效 IoC")
            else:
                print("\n步驟 3/5: 跳過驗證")
            
            # 4. 過濾 IoC
            print("\n步驟 4/5: 過濾 IoC...")
            self.filter = IOCFilter(
                custom_whitelist=whitelist,
                custom_blacklist=blacklist,
                filter_private_ips=filter_private,
                filter_common_fps=filter_fps
            )
            iocs = self.filter.filter_all(iocs)
            total_after_filter = sum(len(v) for v in iocs.values())
            print(f"✓ 過濾完成，保留 {total_after_filter} 個 IoC")
            
            # 5. 格式化輸出
            print("\n步驟 5/5: 生成輸出...")
            formatter = OutputFormatter(file_path)
            output = formatter.format_output(iocs, metadata)
            
            # 保存到文件
            if output_file:
                saved_path = formatter.save_to_file(output, output_file)
                print(f"✓ 結果已保存到: {saved_path}")
            else:
                # 自動生成輸出文件名
                source_name = Path(file_path).stem if not file_path.startswith('http') else 'web_content'
                default_output = project_root / 'output' / f'{source_name}_iocs.json'
                saved_path = formatter.save_to_file(output, str(default_output))
                print(f"✓ 結果已保存到: {saved_path}")
            
            # 打印摘要
            formatter.print_summary(output['summary'])
            
            return output
            
        except FileNotFoundError as e:
            print(f"✗ 錯誤: 文件不存在 - {e}")
            sys.exit(1)
        except Exception as e:
            print(f"✗ 錯誤: {e}")
            import traceback
            traceback.print_exc()
            sys.exit(1)


def main():
    """主函數"""
    parser = argparse.ArgumentParser(
        description='IoC Extractor - 從 CTI 資料中提取 Indicators of Compromise',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用範例:
  # 從 PDF 提取 IoC
  python main.py threat_report.pdf
  
  # 從網頁提取 IoC
  python main.py https://example.com/threat-intel
  
  # 指定輸出文件
  python main.py report.pdf -o results.json
  
  # 不過濾私有 IP
  python main.py report.pdf --no-filter-private
  
  # 使用白名單和黑名單
  python main.py report.pdf --whitelist 192.168.1.1 10.0.0.1 --blacklist malicious.com
        """
    )
    
    parser.add_argument(
        'input',
        help='輸入文件路徑或 URL（支援 PDF, JSON, HTML, TXT 等）'
    )
    
    parser.add_argument(
        '-o', '--output',
        help='輸出 JSON 文件路徑（默認：output/<filename>_iocs.json）'
    )
    
    parser.add_argument(
        '--no-filter-private',
        action='store_true',
        help='不過濾私有 IP 地址'
    )
    
    parser.add_argument(
        '--no-filter-fps',
        action='store_true',
        help='不過濾常見誤報（如 example.com）'
    )
    
    parser.add_argument(
        '--no-validate',
        action='store_true',
        help='不驗證 IoC 的有效性'
    )
    
    parser.add_argument(
        '--whitelist',
        nargs='+',
        help='白名單（這些 IoC 不會被過濾）'
    )
    
    parser.add_argument(
        '--blacklist',
        nargs='+',
        help='黑名單（這些 IoC 會被強制過濾）'
    )
    
    parser.add_argument(
        '-v', '--version',
        action='version',
        version='IoC Extractor v1.0.0'
    )
    
    args = parser.parse_args()
    
    # 創建 CLI 實例並處理文件
    cli = IOCExtractorCLI()
    cli.process_file(
        file_path=args.input,
        filter_private=not args.no_filter_private,
        filter_fps=not args.no_filter_fps,
        validate=not args.no_validate,
        output_file=args.output,
        whitelist=args.whitelist,
        blacklist=args.blacklist
    )


if __name__ == '__main__':
    main()
