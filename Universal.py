"""
网络设备自动化备份脚本
支持华为和思科设备，具备完整的安全验证和错误处理机制
"""

import paramiko
import logging
import time
import json
import os
import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from pathlib import Path
import hashlib
import getpass
from cryptography.fernet import Fernet
import yaml

@dataclass
class DeviceConfig:
    """设备配置类"""
    ip: str
    username: str
    password: str
    device_type: str  # 'huawei' or 'cisco'
    port: int = 22
    timeout: int = 30
    max_retries: int = 3
    retry_delay: int = 5

class NetworkDeviceBackup:
    """网络设备备份主类"""
    
    def __init__(self, config_file: str = "config/devices_config.yaml"):
        """
        初始化备份类
        
        Args:
            config_file: 设备配置文件路径
        """
        self.config_file = config_file
        self.devices: List[DeviceConfig] = []
        self.backup_dir = "config/backups"
        self.log_dir = "config/logs"
        self.encryption_key = None
        
        # 初始化目录
        self._setup_directories()
        
        # 配置日志
        self._setup_logging()
        
        # 加载配置
        self._load_config()
        
        # 初始化加密
        self._setup_encryption()
        
        self.logger.info("网络设备备份系统初始化完成")

    def _setup_directories(self):
        """创建必要的目录"""
        for directory in [self.backup_dir, self.log_dir]:
            Path(directory).mkdir(parents=True, exist_ok=True)

    def _setup_logging(self):
        """配置日志系统"""
        # 确保日志目录存在
        Path(self.log_dir).mkdir(parents=True, exist_ok=True)
        log_filename = f"{self.log_dir}/backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_filename),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)

    def _setup_encryption(self):
        """设置配置文件加密"""
        key_file = "config/backup_key.key"
        key_dir = os.path.dirname(key_file)
        if key_dir:
            Path(key_dir).mkdir(parents=True, exist_ok=True)
            
        if os.path.exists(key_file):
            with open(key_file, 'rb') as f:
                self.encryption_key = f.read()
        else:
            self.encryption_key = Fernet.generate_key()
            with open(key_file, 'wb') as f:
                f.write(self.encryption_key)
            os.chmod(key_file, 0o600)  # 设置文件权限

    def _encrypt_password(self, password: str) -> str:
        """加密密码"""
        fernet = Fernet(self.encryption_key)
        return fernet.encrypt(password.encode()).decode()

    def _decrypt_password(self, encrypted_password: str) -> str:
        """解密密码"""
        fernet = Fernet(self.encryption_key)
        return fernet.decrypt(encrypted_password.encode()).decode()

    def _load_config(self):
        """加载设备配置"""
        try:
            config_dir = os.path.dirname(self.config_file)
            if config_dir:
                Path(config_dir).mkdir(parents=True, exist_ok=True)
                
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    config_data = yaml.safe_load(f)
                
                for device_info in config_data.get('devices', []):
                    # 解密密码
                    if 'encrypted_password' in device_info:
                        password = self._decrypt_password(device_info['encrypted_password'])
                    else:
                        password = device_info['password']
                        # 加密并保存
                        device_info['encrypted_password'] = self._encrypt_password(password)
                        del device_info['password']
                    
                    device = DeviceConfig(
                        ip=device_info['ip'],
                        username=device_info['username'],
                        password=password,
                        device_type=device_info['device_type'],
                        port=device_info.get('port', 22),
                        timeout=device_info.get('timeout', 30),
                        max_retries=device_info.get('max_retries', 3)
                    )
                    self.devices.append(device)
                
                # 保存加密后的配置
                with open(self.config_file, 'w') as f:
                    yaml.safe_dump(config_data, f)
                
                self.logger.info(f"成功加载 {len(self.devices)} 个设备配置")
            else:
                self._create_sample_config()
                
        except Exception as e:
            self.logger.error(f"加载配置失败: {str(e)}")
            raise

    def _create_sample_config(self):
        """创建示例配置文件"""
        # 确保配置文件目录存在
        config_dir = os.path.dirname(self.config_file)
        if config_dir:
            Path(config_dir).mkdir(parents=True, exist_ok=True)
            
        sample_config = {
            'devices': [
                {
                    'ip': '192.168.1.1',
                    'username': 'admin',
                    'encrypted_password': '',
                    'device_type': 'huawei',
                    'port': 22,
                    'timeout': 30,
                    'max_retries': 3
                }
            ]
        }
        
        with open(self.config_file, 'w') as f:
            yaml.safe_dump(sample_config, f)
        
        self.logger.info(f"已创建示例配置文件: {self.config_file}")
        self.logger.info("请编辑该文件并添加您的设备信息")

    def _create_ssh_client(self) -> paramiko.SSHClient:
        """创建SSH客户端"""
        ssh_client = paramiko.SSHClient()
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return ssh_client

    def _connect_device(self, device: DeviceConfig, retry_count: int = 0) -> Optional[paramiko.SSHClient]:
        """
        连接设备，支持重试机制
        
        Args:
            device: 设备配置
            retry_count: 当前重试次数
            
        Returns:
            SSH客户端对象或None
        """
        try:
            self.logger.info(f"尝试连接设备 {device.ip} (尝试 {retry_count + 1}/{device.max_retries})")
            
            ssh_client = self._create_ssh_client()
            
            # 设置连接超时
            ssh_client.connect(
                hostname=device.ip,
                port=device.port,
                username=device.username,
                password=device.password,
                timeout=device.timeout,
                look_for_keys=False,
                allow_agent=False
            )
            
            self.logger.info(f"成功连接到设备 {device.ip}")
            return ssh_client
            
        except paramiko.AuthenticationException:
            self.logger.error(f"设备 {device.ip} 认证失败")
            return None
            
        except paramiko.SSHException as e:
            self.logger.warning(f"设备 {device.ip} SSH连接异常: {str(e)}")
            
        except Exception as e:
            self.logger.warning(f"设备 {device.ip} 连接错误: {str(e)}")
        
        # 重试逻辑
        if retry_count < device.max_retries - 1:
            self.logger.info(f"等待 {device.retry_delay} 秒后重试...")
            time.sleep(device.retry_delay)
            return self._connect_device(device, retry_count + 1)
        else:
            self.logger.error(f"设备 {device.ip} 连接失败，已达最大重试次数")
            return None

    def _execute_command(self, ssh_client: paramiko.SSHClient, command: str, timeout: int = 30) -> Tuple[bool, str]:
        """
        执行命令并返回结果
        
        Args:
            ssh_client: SSH客户端
            command: 要执行的命令
            timeout: 命令超时时间
            
        Returns:
            (成功标志, 命令输出)
        """
        try:
            stdin, stdout, stderr = ssh_client.exec_command(command, timeout=timeout)
            
            # 读取输出
            output = stdout.read().decode('utf-8', errors='ignore')
            error = stderr.read().decode('utf-8', errors='ignore')
            
            if error and "Invalid input" not in error:  # 忽略一些预期的错误
                self.logger.warning(f"命令执行可能有误: {error.strip()}")
                return False, output + "\n" + error
            
            return True, output
            
        except Exception as e:
            self.logger.error(f"执行命令失败: {str(e)}")
            return False, str(e)

    def _get_huawei_config(self, ssh_client: paramiko.SSHClient) -> Tuple[bool, str]:
        """获取华为设备配置"""
        try:
            # 进入系统视图并获取配置
            commands = [
                "system-view",
                "display current-configuration"
            ]
            
            full_output = ""
            for command in commands:
                success, output = self._execute_command(ssh_client, command)
                full_output += output + "\n"
                if not success:
                    return False, full_output
            
            return True, full_output
            
        except Exception as e:
            self.logger.error(f"获取华为配置失败: {str(e)}")
            return False, str(e)

    def _get_cisco_config(self, ssh_client: paramiko.SSHClient) -> Tuple[bool, str]:
        """获取思科设备配置"""
        try:
            # 禁用分页并获取配置
            commands = [
                "terminal length 0",
                "show running-config"
            ]
            
            full_output = ""
            for command in commands:
                success, output = self._execute_command(ssh_client, command)
                full_output += output + "\n"
                if not success:
                    return False, full_output
            
            return True, full_output
            
        except Exception as e:
            self.logger.error(f"获取思科配置失败: {str(e)}")
            return False, str(e)

    def _validate_config(self, config_content: str, device_type: str) -> bool:
        """
        验证配置文件有效性
        
        Args:
            config_content: 配置内容
            device_type: 设备类型
            
        Returns:
            验证结果
        """
        if not config_content or len(config_content.strip()) < 100:
            self.logger.error("配置内容过短或为空")
            return False
        
        # 检查基本关键字
        validation_patterns = {
            'huawei': [r'sysname', r'interface', r'ip address'],
            'cisco': [r'hostname', r'interface', r'ip address']
        }
        
        patterns = validation_patterns.get(device_type, [])
        for pattern in patterns:
            if not re.search(pattern, config_content, re.IGNORECASE):
                self.logger.warning(f"配置中未找到预期的模式: {pattern}")
                return False
        
        self.logger.info("配置文件验证通过")
        return True

    def _save_config(self, device: DeviceConfig, config_content: str) -> Tuple[bool, str]:
        """
        保存配置文件
        
        Args:
            device: 设备配置
            config_content: 配置内容
            
        Returns:
            (成功标志, 文件路径)
        """
        try:
            # 确保备份目录存在
            Path(self.backup_dir).mkdir(parents=True, exist_ok=True)
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"{device.ip}_{device.device_type}_{timestamp}.cfg"
            filepath = os.path.join(self.backup_dir, filename)
            
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(config_content)
            
            # 计算文件哈希
            file_hash = hashlib.md5(config_content.encode()).hexdigest()
            
            # 保存元数据
            metadata = {
                'device_ip': device.ip,
                'device_type': device.device_type,
                'backup_time': timestamp,
                'file_hash': file_hash,
                'file_size': len(config_content)
            }
            
            metadata_file = filepath + '.meta'
            with open(metadata_file, 'w') as f:
                json.dump(metadata, f, indent=2)
            
            self.logger.info(f"配置已保存: {filepath} (大小: {len(config_content)} 字节, MD5: {file_hash})")
            return True, filepath
            
        except Exception as e:
            self.logger.error(f"保存配置文件失败: {str(e)}")
            return False, str(e)

    def backup_device(self, device: DeviceConfig) -> bool:
        """
        备份单个设备
        
        Args:
            device: 设备配置
            
        Returns:
            备份成功标志
        """
        self.logger.info(f"开始备份设备 {device.ip} ({device.device_type})")
        
        ssh_client = None
        try:
            # 连接设备
            ssh_client = self._connect_device(device)
            if not ssh_client:
                return False
            
            # 根据设备类型获取配置
            if device.device_type.lower() == 'huawei':
                success, config_content = self._get_huawei_config(ssh_client)
            elif device.device_type.lower() == 'cisco':
                success, config_content = self._get_cisco_config(ssh_client)
            else:
                self.logger.error(f"不支持的设备类型: {device.device_type}")
                return False
            
            if not success:
                self.logger.error(f"获取设备 {device.ip} 配置失败")
                return False
            
            # 验证配置
            if not self._validate_config(config_content, device.device_type):
                self.logger.error(f"设备 {device.ip} 配置验证失败")
                return False
            
            # 保存配置
            save_success, filepath = self._save_config(device, config_content)
            if not save_success:
                return False
            
            self.logger.info(f"设备 {device.ip} 备份完成")
            return True
            
        except Exception as e:
            self.logger.error(f"备份设备 {device.ip} 时发生异常: {str(e)}")
            return False
            
        finally:
            # 确保连接关闭
            if ssh_client:
                ssh_client.close()
                self.logger.debug(f"已关闭设备 {device.ip} 的连接")

    def backup_all_devices(self):
        """备份所有设备"""
        self.logger.info(f"开始备份所有设备，共 {len(self.devices)} 个设备")
        
        success_count = 0
        failed_devices = []
        
        for device in self.devices:
            if self.backup_device(device):
                success_count += 1
            else:
                failed_devices.append(device.ip)
        
        # 生成备份报告
        self._generate_report(success_count, failed_devices)
        
        self.logger.info(f"备份完成: 成功 {success_count}/{len(self.devices)}")
        if failed_devices:
            self.logger.warning(f"失败的设备: {', '.join(failed_devices)}")

    def _generate_report(self, success_count: int, failed_devices: List[str]):
        """生成备份报告"""
        # 确保日志目录存在
        Path(self.log_dir).mkdir(parents=True, exist_ok=True)
        
        report = {
            'backup_time': datetime.now().isoformat(),
            'total_devices': len(self.devices),
            'successful_backups': success_count,
            'failed_backups': len(failed_devices),
            'failed_devices': failed_devices,
            'backup_directory': os.path.abspath(self.backup_dir)
        }
        
        report_file = f"{self.log_dir}/backup_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        self.logger.info(f"备份报告已生成: {report_file}")

    def add_device_interactive(self):
        """交互式添加设备"""
        print("\n=== 添加新设备 ===")
        
        ip = input("设备IP地址: ").strip()
        username = input("用户名: ").strip()
        password = getpass.getpass("密码: ")
        device_type = input("设备类型 (huawei/cisco): ").strip().lower()
        
        if device_type not in ['huawei', 'cisco']:
            print("错误: 设备类型必须是 'huawei' 或 'cisco'")
            return
        
        # 创建新设备配置
        new_device = DeviceConfig(
            ip=ip,
            username=username,
            password=password,
            device_type=device_type
        )
        
        # 添加到设备列表
        self.devices.append(new_device)
        
        # 更新配置文件
        self._update_config_file()
        
        print(f"设备 {ip} 已成功添加")

    def _update_config_file(self):
        """更新配置文件"""
        # 确保配置文件目录存在
        config_dir = os.path.dirname(self.config_file)
        if config_dir:
            Path(config_dir).mkdir(parents=True, exist_ok=True)
            
        config_data = {'devices': []}
        
        for device in self.devices:
            device_info = {
                'ip': device.ip,
                'username': device.username,
                'encrypted_password': self._encrypt_password(device.password),
                'device_type': device.device_type,
                'port': device.port,
                'timeout': device.timeout,
                'max_retries': device.max_retries
            }
            config_data['devices'].append(device_info)
        
        with open(self.config_file, 'w') as f:
            yaml.safe_dump(config_data, f)
        
        self.logger.info("配置文件已更新")

def main():
    """主函数"""
    try:
        # 创建备份实例
        backup_system = NetworkDeviceBackup()
        
        while True:
            print("\n=== 网络设备备份系统 ===")
            print("1. 备份所有设备")
            print("2. 添加新设备")
            print("3. 退出")
            
            choice = input("\n请选择操作 (1-3): ").strip()
            
            if choice == '1':
                backup_system.backup_all_devices()
            elif choice == '2':
                backup_system.add_device_interactive()
            elif choice == '3':
                print("再见！")
                break
            else:
                print("无效选择，请重新输入")
                
    except KeyboardInterrupt:
        print("\n程序被用户中断")
    except Exception as e:
        print(f"程序执行出错: {str(e)}")

if __name__ == "__main__":
    main()