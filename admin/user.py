import hashlib
import bcrypt

from flask import Flask, request
from flask_sqlalchemy import SQLAlchemy

from model.user import User

# 建立flask对象
app = Flask(__name__)
# 载入配置文件
app.config.from_pyfile('../config.py')
# 创建数据库对象
db = SQLAlchemy(app)

#通过输入的用户名查找密码
def selectpassword(username):  #这里返回的密码经由hash加密
    T = User.query.filter_by(username=username).all()
    if T:
        for u in T:
            Tpassword = u.password
        return Tpassword
    else:
        return 0

#密码比对
def check(username,password):
    user = User()
    user.username=username
    Tpassword=selectpassword(username)
    
    # 检查是否是旧的MD5哈希（长度为32）
    if len(Tpassword) == 32:
        # 旧的MD5验证
        md5password=encode_md5(password)
        if str(md5password) == str(Tpassword):
            # 自动升级到bcrypt
            new_hash = encode_bcrypt(password)
            user.updatepassword(new_hash)
            return '登录成功'
    else:
        # 新的bcrypt验证
        if verify_password(password, Tpassword):
            return '登录成功'
    
    return '登录失败'

# 旧的MD5编码（用于向后兼容）
def encode_md5(password):
    md5 = hashlib.md5()
    md5.update(password.encode())
    return md5.hexdigest()

# 新的bcrypt编码
def encode_bcrypt(password):
    salt = bcrypt.gensalt(12)
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

# 验证bcrypt密码
def verify_password(password, hashed_password):
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))
    except:
        return False

def updatepassword(username,password,newpassword):
    user = User()
    user.username=username
    Tpassword=selectpassword(username)
    
    # 验证旧密码
    password_valid = False
    if len(Tpassword) == 32:
        # 旧的MD5验证
        md5password=encode_md5(password)
        if str(md5password) == str(Tpassword):
            password_valid = True
    else:
        # 新的bcrypt验证
        if verify_password(password, Tpassword):
            password_valid = True
    
    if password_valid:
        # 使用新的bcrypt算法
        new_hash = encode_bcrypt(newpassword)
        result=user.updatepassword(new_hash)
        if result:
            return 0 #修改成功
        else:
            return 1 #修改失败
    else:
        return 1 #修改失败

