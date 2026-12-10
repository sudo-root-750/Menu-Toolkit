import os
import typer
from utils.banner import print_banner
#<---Import_Network_Tools--->
from modules.network.pingip import ping
from modules.network.portscan import portscan
from modules.network.whois_lookup import whois
from modules.network.http_headers import http_headers
from modules.network.ssl_checker import ssl_checker
from modules.network.dns_lookup import dns_lookup
from modules.network.speedtest import speedtest
from modules.network.ping_sweep import ping_sweep
from modules.network.wifi_info import wifi_info
from modules.network.packet_sniffer import packet_sniffer
from modules.network.tcp_check import tcp_check
from modules.network.network_monitor import network_monitor
from modules.network.http_server import http_server
from modules.network.ip_blacklist import ip_blacklist
from modules.network.site_monitor import site_monitor
from modules.network.port_forward_check import port_forward_check
from modules.network.local_info import local_info
from modules.network.domain_expiry import domain_expiry
from modules.network.dns_full import dns_full
from modules.network.robots_sitemap import robots_sitemap
from modules.network.lan_transfer import lan_transfer
from modules.network.email_records import email_records
from modules.network.file_download import file_download
from modules.network.mtu_finder import mtu_finder
#<---Import_System_Tools--->
from modules.system.system_info import system_info
from modules.system.process_viewer import process_viewer
from modules.system.open_connections import open_connections
from modules.system.disk_usage import disk_usage
from modules.system.usb_devices import usb_devices
#<---Import_Security_Tools--->
from modules.security.crypto_tool import crypto_tool
from modules.security.hash_tool import hash_tool
from modules.security.password_tool import password_tool
from modules.security.security_audit import security_audit
from modules.security.url_safety import url_safety
from modules.security.hosts_check import hosts_check
from modules.security.email_header import email_header
from modules.security.startup_viewer import startup_viewer
from modules.security.token_generator import token_generator
from modules.security.totp_tool import totp_tool
from modules.security.username_osint import username_osint
from modules.security.phone_osint import phone_osint
from modules.security.website_osint import website_osint
from modules.security.email_osint import email_osint
#<---Start_Menu--->
print_banner()
def main():
    while True:       
        choice = input("Enter Number Item: \n >> 1.network menu(24) \n >> 2.system menu(5) \n >> 3.security menu(14) \n > 00.exit \n \n>>>").strip().lower()

        match choice:
            case "1":
                network_menu()
            case "2":
                system_menu()
            case "3":
                security_menu()    
            case "00":
                typer.echo("bye")
                raise SystemExit

            case _:
                typer.echo("Invalid command. Try '0-9'.")
#<---Network_Menu--->
def network_menu():
    while True:
        choice = input("Enter command: \n > 1.ping \n > 2.portscan \n > 3.whois \n > 4.http_headers \n > 5.ssl_checker \n > 6.dns_lookup \n > 7.speedtest \n > 8.ping_sweep  \n > 9.wifi_info \n > 10.packet_sniffer \n > 11.tcp_check \n > 12.network_monitor \n > 13.http_server \n > 14.ip_blacklist \n > 15.site_monitor \n > 16.port_forward_check \n > 17.local_info \n > 18.domain_expiry \n > 19.dns_full \n > 20.robots_sitemap \n > 21.lan_transfer \n > 22.email_records \n > 23.file_download \n > 24.mtu_finder \n> 0.back \n > 00.exit \n \n>>>").strip().lower()

        match choice:
            case "1":
                ping()
            case "2":
                portscan()
            case "3":
                whois()
            case "4":
                http_headers()
            case "5":
                ssl_checker()
            case "6":
                dns_lookup()
            case "7":
                speedtest() 
            case "8":
                ping_sweep()
            case "9":
                wifi_info()
            case "10":
                packet_sniffer() 
            case "11":
                tcp_check() 
            case "12":
                network_monitor()
            case "13":
                http_server()
            case "14":
                ip_blacklist()
            case "15":
                site_monitor()
            case "16":
                port_forward_check()
            case "17":
                local_info()                   
            case "18":
                domain_expiry() 
            case "19":
                dns_full()
            case "20":
                robots_sitemap()
            case "21":
                lan_transfer() 
            case "22":
                email_records()
            case "23":
                file_download() 
            case "24":
                mtu_finder()                           
            case "0":
                return
            case "00":
                typer.echo("good bye")
                raise SystemExit

            case _:
                typer.echo("Invalid command. Try '0-9'.")
#<---System_Menu--->
def system_menu():
    while True:
        choice = input("System Menu: \n > 1.system info \n > 2.process viewer \n > 3.open connections \n > 4.disk_usage \n > 5.usb_devices \n > 0.back \n > 00.exit \n \n>>>").strip().lower()

        match choice:
            case "1":
                system_info()
            case "2":
                process_viewer()
            case "3":
                open_connections()
            case "4":
                disk_usage()
            case "5":
                usb_devices()        
            case "0":
                return
            case "00":
                typer.echo("bye")
                raise SystemExit
            case _:
                typer.echo("Invalid command. Try '1', '0' or '00'.") 
#<---Security_Menu--->
def security_menu():
    while True:
        choice = input("Security Menu: \n > 1.crypto_tool \n > 2.hash_tool \n > 3.password_tool \n > 4.security_audit \n > 5.url_safety \n > 6.hosts_check \n > 7.email_header \n > 8.startup_viewer \n > 9.token_generator \n > 10.totp_tool \n > 11.username_osint \n > 12.phone_osint \n > 13.website_osint \n > 14.email_osint \n> 0.back \n > 00.exit \n \n >>>").strip().lower()

        match choice:
            case "1":
                crypto_tool()
            case "2":
                hash_tool() 
            case "3":
                password_tool()
            case "4":
                security_audit()
            case "5":
                url_safety()
            case "6":
                hosts_check()
            case "7":
                email_header()
            case "8":
                startup_viewer()
            case "9":
                token_generator()
            case "10":
                totp_tool() 
            case "11":
                username_osint()
            case "12":
                phone_osint()
            case "13":
                website_osint()
            case "14":
                email_osint()    
            case "0":
                return
            case "00":
                typer.echo("bye")
                raise SystemExit
            case _:
                typer.echo("Invalid command. Try '1', '0' or '00'.")              
if __name__ == "__main__":
    main()