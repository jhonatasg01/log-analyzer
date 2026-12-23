def title():
    banner = r"""
 _                                        _                    
| |                     /\               | |                   
| |     ___   __ _     /  \   _ __   __ _| |_   _ _______ _ __ 
| |    / _ \ / _` |   / /\ \ | '_ \ / _` | | | | |_  / _ \ '__|
| |___| (_) | (_| |  / ____ \| | | | (_| | | |_| |/ /  __/ |   
|______\___/ \__, | /_/    \_\_| |_|\__,_|_|\__, /___\___|_|   
              __/ |                          __/ |             
             |___/                          |___/              
v1.6"""
    print(banner)

def linha() -> str:
    return "-" * 80

def menu():
    print(linha())
    opcoes = ["Logs brutos", "Resumo dos logs", "IPs suspeito", "Sair"]
    for i, n in enumerate(opcoes, start=1):
        print(f"\033[1;33m{i}\033[m - \033[1;34m{n}\033[m")
