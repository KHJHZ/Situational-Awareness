import os
import re
import config
import subprocess
import ipaddress

def validate_ip(ip):
    """验证IP地址格式"""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def defend(ip):
#     禁ip命令:
#     '''iptables -A INPUT -p tcp -s 182.150.63.121 -j DROP
# iptables -A INPUT -p tcp -s 182.150.63.121 -j ACCEPT
# if iptables -A INPUT -p tcp -s 182.150.63.121 -j ACCEPT;then echo 1;fi '''
    try:
        if not validate_ip(ip):
            return 1
        
        # 使用subprocess.run，避免命令注入
        result = subprocess.run(
            ['iptables', '-A', 'INPUT', '-p', 'tcp', '-s', ip, '-j', 'DROP'],
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            return 0  # 防御成功
        return 1
    except:
        return 1

def accept(ip):
    try:
        if not validate_ip(ip):
            return 1
        
        result = subprocess.run(
            ['iptables', '-A', 'INPUT', '-p', 'tcp', '-s', ip, '-j', 'ACCEPT'],
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            return 0
        return 1
    except:
        return 1

def lockfile(path):
    # 锁死文件夹
    # '''chattr -R +i /var/www/html'''
    # 解锁文件夹
    # ''' chattr -R -i /var/www/html'''
    try:
        # 验证路径安全性
        if '..' in path or not os.path.exists(path):
            return 1
        
        result = subprocess.run(
            ['chattr', '-R', '+i', path],
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            return 0
        return 1
    except:
        return 1

def unlockfile(path):
    try:
        # 验证路径安全性
        if '..' in path or not os.path.exists(path):
            return 1
        
        result = subprocess.run(
            ['chattr', '-R', '-i', path],
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            return 0
        return 1
    except:
        return 1


def waffilter(x): #为了本系统的安全性，设置waf
    sqlrule = config.sqlrule
    xssrule=config.xssrule
    backrule=config.backrule
    rule=sqlrule+xssrule+backrule
    x=x.strip()
    for i in rule:
        if i in x:
            x = 'error'
        else:
            pass
    return x