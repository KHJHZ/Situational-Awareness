import os
from datetime import timedelta
from dotenv import load_dotenv

# 加载环境变量
load_dotenv()

DEBUG = True
SQLALCHEMY_ECHO = False
SQLALCHEMY_TRACK_MODIFICATIONS=True

# 数据库配置
DB_USER = os.getenv('DB_USER', 'root1')
DB_PASSWORD = os.getenv('DB_PASSWORD', '123456789')
DB_NAME = os.getenv('DB_NAME', 'situational')
DB_HOST = os.getenv('DB_HOST', 'localhost')
DB_PORT = os.getenv('DB_PORT', '3306')

SQLALCHEMY_DATABASE_URI = f'mysql+pymysql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}?charset=utf8'
SQLALCHEMY_POOL_SIZE = 100

#邮箱设定
MAIL_SERVER = 'smtp.qq.com'
MAIL_PORT= 587
MAIL_USE_TLS = True
MAIL_USERNAME = os.getenv('MAIL_USERNAME', 'yoursender@qq.com')
MAIL_PASSWORD = os.getenv('MAIL_PASSWORD', 'yourpassword')

#登录session设置
SECRET_KEY=os.urandom(24)
PERMANENT_SESSION_LIFETIME=timedelta(hours=5)


# Web日志路径
apache_log = '/var/log/apache2/access.log'

#爆破次数设定
burst_num=30

# SQL 注入攻击匹配规则
sqlrule = "'|--|update|extractvalue|union|select|substr|information_schema|drop|insert|delete|alter|truncate|exec|xp_|".split(
    '|')
# XSS 跨站攻击匹配规则
xssrule = "script|iframe|javascript|onerror|onmouseover|/>|onload|onclick|onfocus|onblur|expression|".split('|')
# 木马后门 匹配规则
backrule = "eval|assert|system|shell_exec|passthru|exec|eval|system|passthru|shell_exec|popen|proc_open|".split('|')
# 目录遍历攻击匹配规则
dirtraversalrule = "../|..\\|/etc/passwd|/etc/shadow|windows\\system32|".split('|')
# 命令注入攻击匹配规则
commandinjectionrule = "&&|;|\|\||`|exec|system|passthru|shell_exec|".split('|')
# 敏感文件访问规则
sensitivefilerule = "backup|config|.env|.git|.svn|/etc/|".split('|')


#type设置
attackType = {
    100: '无威胁',
    101: 'XSS跨站',
    102: 'SQL注入',
    103: '目录扫描',
    104: 'DoS攻击',
    105: '暴力破解',
    106: '木马后门',
    107: 'SSH爆破',
    108: '目录遍历',
    109: '命令注入',
    110: '敏感文件访问',
    111: 'CSRF攻击',
    112: '文件上传攻击'
}

# 要监视是否正常运行的程序列表
process = ['apache', 'mysqld', 'vsftpd', 'sshd']


# 本地配置
local_ip = os.getenv('LOCAL_IP', '10.16.9.22')
local_adapter = os.getenv('LOCAL_ADAPTER', 'any')  #网卡名字可不指定
local_coord = list(map(float, os.getenv('LOCAL_COORD', '113.032067,25.793589').split(',')))
local_city = os.getenv('LOCAL_CITY', '郴州')


# 流量统计单位
stream_unit = 1024               # KB
# stream_unit = 1024 * 1024        # MB
# stream_unit = 1024 * 1024 * 1024 # GB
