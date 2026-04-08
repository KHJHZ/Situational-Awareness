import json
from socket import gethostname, gethostbyname
from time import ctime, strftime
from urllib.parse import unquote

from scapy.all import *
from model.network import Network
import config
import admin.ipanalyse as ipanalyse
from model.raw_data import Raw_data


def evilAnalyse(args):
    """恶意流量分析"""
    try:
        # 检查参数类型
        if not isinstance(args, str):
            return 0, 100
            
        # 多参数
        if '&' in args and '=' in args:
            args = args.split('&')
        # 单参数
        elif '=' in args and '&' not in args:
            args = [args]
        # 上传文件时的文件参数
        elif 'boundary=----' in args:
            args = [args]
        # 无参数
        else:
            return 0, 100
            
        for param in args:
            try:
                # 提取参数值
                indx = param.index('=')
                value = param[indx + 1:]
                value = unquote(value).lower()
                # SQL 注入判断
                rule = config.sqlrule
                for i in rule:
                    if i in value:
                        return 1, 102
                # XSS 判断
                rule = config.xssrule
                for i in rule:
                    if i in value:
                        return 1, 101
                # 木马后门判断
                rule = config.backrule
                for i in rule:
                    if i in value:
                        return 1, 106
                # 目录遍历判断
                rule = config.dirtraversalrule
                for i in rule:
                    if i in value:
                        return 1, 108
                # 命令注入判断
                rule = config.commandinjectionrule
                for i in rule:
                    if i in value:
                        return 1, 109
                # 敏感文件访问判断
                rule = config.sensitivefilerule
                for i in rule:
                    if i in value:
                        return 1, 110
            except ValueError:
                # 参数格式错误，跳过此参数
                continue
        return 0, 100
    except Exception as e:
        con = ctime() + ' [evilAnalyse] ' + str(e)
        with open('./output/analyse/network/error_log.log', 'a+') as ef:
            ef.write(con + '\n')#记录日志报错
        return 0, 100


# 批量处理缓存
network_cache = []
ip_analysis_cache = set()

# 批量处理阈值
BATCH_SIZE = 100

def flush_cache():
    """批量处理缓存中的数据"""
    global network_cache, ip_analysis_cache
    
    if network_cache:
        try:
            from common.database import db
            for network in network_cache:
                db.session.add(network)
            db.session.commit()
        except Exception as e:
            con = ctime() + ' [flush_cache] ' + str(e)
            with open('./output/analyse/network/error_log.log', 'a+') as ef:
                ef.write(con + '\n')
            db.session.rollback()
        finally:
            network_cache = []
    
    if ip_analysis_cache:
        try:
            for ip in ip_analysis_cache:
                ipanalyse.seperate_ip(ip)
        except Exception as e:
            con = ctime() + ' [flush_ip_cache] ' + str(e)
            with open('./output/analyse/network/error_log.log', 'a+') as ef:
                ef.write(con + '\n')
        finally:
            ip_analysis_cache = set()

def httpAnalyse(load, pkt):
    """HTTP 流量分析"""
    global network_cache, ip_analysis_cache
    
    # byte 转 str
    try:
        s = str(load.decode())
    except UnicodeDecodeError:
        s = str(load)
        if s[:2] == "b'":
            s = s[2:-1]
    except Exception as e:
        con = ctime() + ' [httpAnalyse] ' + str(e)
        with open('./output/analyse/network/error_log.log', 'a+') as ef:
            ef.write(con + '\n')
        return
    
    # 分析 POST 请求
    if 'POST /' in s[:10]:
        try:
            srcIP = pkt["IP"].src
            tmpVar = s.split('\r\n\r\n')
            # 有参数
            if len(tmpVar) > 1:
                args = tmpVar[1]
                isEvil, evilType = evilAnalyse(args)
            # 无参数
            else:
                args = ''
                isEvil, evilType = 0, 100

            time = strftime('%m/%d %H:%m')
            network=Network()
            network.attack_type=evilType
            network.srcip=srcIP
            network.time=time
            network.raw_request=s

            if network.attack_type != 100:#存在威胁
                # 添加到缓存
                network_cache.append(network)
                ip_analysis_cache.add(srcIP)
                
                # 达到批量处理阈值
                if len(network_cache) >= BATCH_SIZE:
                    flush_cache()

        except Exception as e:
            con = ctime() + ' [httpAnalyse-POST] ' + str(e)
            with open('./output/analyse/network/error_log.log', 'a+') as ef:
                ef.write(con + '\n')
    # 分析 GET 请求
    elif 'GET /' in s[:10]:
        try:
            srcIP = pkt["IP"].src
            tmpVar = s.split(' HTTP/1')[0]
            indx = tmpVar.find('?')
            # 无参数
            if indx == -1:
                args = ''
                isEvil, evilType = 0, 100
            # 有参数
            else:
                args = tmpVar[indx + 1:]
                isEvil, evilType = evilAnalyse(args)
            time = strftime('%m/%d %H:%m')

            network = Network()
            network.attack_type = evilType
            network.srcip = srcIP
            network.time = time
            network.raw_request = s

            if network.attack_type != 100:
                # 添加到缓存
                network_cache.append(network)
                ip_analysis_cache.add(srcIP)
                
                # 达到批量处理阈值
                if len(network_cache) >= BATCH_SIZE:
                    flush_cache()
        except Exception as e:
            con = ctime() + ' [httpAnalyse-GET] ' + str(e)
            with open('./output/analyse/network/error_log.log', 'a+') as ef:
                ef.write(con + '\n')

def flowanalyse(pkt):
    """对每个数据包进行分析"""
    global network_cache, ip_analysis_cache
    try:
        # 进出口流量统计
        ip=config.local_ip
        network = Network()
        
        if 'IP' not in pkt:
            return
            
        if ip == pkt['IP'].dst: #入口流量
            network.trafficIn += len(pkt)
            # 仅分析入站流量
            # 判断是否是带有数据的 TCP 数据包
            if pkt.haslayer('TCP') and pkt.haslayer('Raw'):#读取传输层和应用层
                # 如果是 HTTP 则传入 analyse 函数对内容进行分析
                if pkt['TCP']:
                    try:
                        load = pkt['Raw'].load
                        httpAnalyse(load, pkt)
                    except Exception as e:
                        con = ctime() + ' [flowanalyse-TCP] ' + str(e)
                        with open('./output/analyse/network/error_log.log', 'a+') as ef:
                            ef.write(con + '\n')
            # 判断是否是 Ping of Death
            elif pkt.haslayer('ICMP') and len(pkt) > 1400:
                try:
                    time = strftime('%m/%d %H:%m')
                    network.srcip=pkt['IP'].src
                    network.attack_type=104
                    network.time=time
                    # 添加到缓存
                    network_cache.append(network)
                    ip_analysis_cache.add(pkt['IP'].src)
                    
                    # 达到批量处理阈值
                    if len(network_cache) >= BATCH_SIZE:
                        flush_cache()
                except Exception as e:
                    con = ctime() + ' [flowanalyse-ICMP] ' + str(e)
                    with open('./output/analyse/network/error_log.log', 'a+') as ef:
                        ef.write(con + '\n')
        else:
            network.trafficOut += len(pkt)
        
        # 在整点时统计出入站流量
        now_time = strftime('%H:00')
        # print(now_time)
        if now_time in network.tmp_time:
            network.tmp_time.remove(now_time)
            # 如在 13 点则统计的是 12 点的流量, 0 点则统计 23 点的流量
            if now_time == '00:00':
                check_time = '23:00'
            else:
                check_time = '{:0>2d}:00'.format(int(now_time[:2]) - 1)
            # print(network.trafficIn // config.stream_unit)
            # print(network.trafficOut // config.stream_unit)
            network.all_time[check_time] = [
                network.trafficIn // config.stream_unit, network.trafficOut // config.stream_unit]
            print(network.all_time[check_time])
            if check_time == '00:00':
                for otime in network.all_time:
                    if otime != '00:00':
                        network.all_time[otime] = [0, 0]
            # network.trafficIn = 0
            # network.trafficOut = 0 #因为我直接传的是model，并不是self，所以不需要每次都初始化为0
            # print(network.all_time)
            # with open('./output/stream_status.log', 'w') as f:
            #     f.write(network.all_time)
            try:
                with open('./output/analyse/network/flowStatistics.txt', 'a') as f:
                    f.write(json.dumps(network.all_time))
            except Exception as e:
                con = ctime() + ' [flowanalyse-write] ' + str(e)
                with open('./output/analyse/network/error_log.log', 'a+') as ef:
                    ef.write(con + '\n')
        if network.tmp_time == []:
            network.tmp_time = ['00:00', '01:00', '02:00', '03:00', '04:00', '05:00', '06:00', '07:00', '08:00',
                                   '09:00', '10:00', '11:00', '12:00', '13:00', '14:00', '15:00', '16:00', '17:00',
                                   '18:00', '19:00', '20:00', '21:00', '22:00', '23:00']
            network.tmp_time.remove(now_time)
    except Exception as e:
        con = ctime() + ' [flowanalyse] ' + str(e)
        with open('./output/analyse/network/error_log.log', 'a+') as ef:
            ef.write(con + '\n')

def networkanalyse():
    # pkt = sniff(filter='ip dst {} and ip src {}'.format(config.local_ip, config.local_ip),prn=flowanalyse)
    pkt = sniff(filter='ip dst {} or ip src {}'.format(config.local_ip, config.local_ip),prn=flowanalyse)

# networkanalyse()