# -*- coding:utf-8 -*-
"""数据库连接管理模块"""

from flask import Flask
from flask_sqlalchemy import SQLAlchemy
import config

# 创建全局Flask应用实例
app = Flask(__name__)
# 载入配置文件
app.config.from_pyfile('../config.py')
# 创建全局数据库对象
db = SQLAlchemy(app)

# 提供获取数据库连接的函数
def get_db():
    """获取数据库连接"""
    return db

# 提供数据库会话管理
def get_session():
    """获取数据库会话"""
    return db.session

# 提交事务
def commit():
    """提交事务"""
    try:
        db.session.commit()
        return True
    except Exception as e:
        db.session.rollback()
        return False

# 回滚事务
def rollback():
    """回滚事务"""
    db.session.rollback()

# 关闭会话
def close():
    """关闭会话"""
    db.session.close()