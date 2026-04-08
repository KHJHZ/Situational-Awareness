# -*- coding:utf-8 -*-
# 网络安全威胁可视化平台 - 数据库模型

from flask import Flask
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config.from_pyfile('config.py')
db = SQLAlchemy(app)

class Network(db.Model):
    __tablename__ = 'network'

    id = db.Column(db.Integer, primary_key=True, nullable=False)
    srcip = db.Column(db.String(200), nullable=False)
    dstip = db.Column(db.String(200), nullable=False)
    time = db.Column(db.String(200), nullable=False)
    attack_type = db.Column(db.String(200), nullable=False)
    raw_request = db.Column(db.Text)
    trafficIn = db.Column(db.Integer)
    trafficOut = db.Column(db.Integer)

    def __init__(self, id=None, srcip=None, dstip=None, time=None, attack_type=None, raw_request=None, trafficIn=None, trafficOut=None):
        self.id = id
        self.srcip = srcip
        self.dstip = dstip
        self.time = time
        self.attack_type = attack_type
        self.raw_request = raw_request
        self.trafficIn = trafficIn
        self.trafficOut = trafficOut

class Apache(db.Model):
    __tablename__ = 'apache'

    id = db.Column(db.Integer, primary_key=True, nullable=False)
    ip = db.Column(db.String(200), nullable=False)
    time = db.Column(db.String(200), nullable=False)
    num = db.Column(db.String(200), nullable=False)
    attack_type = db.Column(db.String(200), nullable=False)
    raw_request = db.Column(db.Text)

    def __init__(self, id=None, ip=None, time=None, num=None, attack_type=None, raw_request=None):
        self.id = id
        self.ip = ip
        self.time = time
        self.num = num
        self.attack_type = attack_type
        self.raw_request = raw_request

class Ssh(db.Model):
    __tablename__ = 'ssh'

    id = db.Column(db.Integer, primary_key=True, nullable=False)
    ip = db.Column(db.String(200), nullable=False)
    time = db.Column(db.String(200), nullable=False)
    num = db.Column(db.String(200), nullable=False)
    attack_type = db.Column(db.String(200), nullable=False)

    def __init__(self, id=None, ip=None, time=None, num=None, attack_type=None):
        self.id = id
        self.ip = ip
        self.time = time
        self.num = num
        self.attack_type = attack_type

class Ip(db.Model):
    __tablename__ = 'ip'

    id = db.Column(db.Integer, primary_key=True, nullable=False)
    ip_address = db.Column(db.String(200), nullable=False, unique=True)
    country_name = db.Column(db.String(200))
    country_specificname = db.Column(db.String(200))
    city_name = db.Column(db.String(200))
    latitude = db.Column(db.String(200))
    longitude = db.Column(db.String(200))

    def __init__(self, id=None, ip_address=None, country_name=None, country_specificname=None, city_name=None, latitude=None, longitude=None):
        self.id = id
        self.ip_address = ip_address
        self.country_name = country_name
        self.country_specificname = country_specificname
        self.city_name = city_name
        self.latitude = latitude
        self.longitude = longitude

class RawData(db.Model):
    __tablename__ = 'raw_data'

    id = db.Column(db.Integer, primary_key=True, nullable=False)
    srcip = db.Column(db.String(200), nullable=False)
    dstip = db.Column(db.String(200), nullable=False)
    raw_request = db.Column(db.Text, nullable=False)
    time = db.Column(db.String(200), nullable=False)

    def __init__(self, id=None, srcip=None, dstip=None, raw_request=None, time=None):
        self.id = id
        self.srcip = srcip
        self.dstip = dstip
        self.raw_request = raw_request
        self.time = time

