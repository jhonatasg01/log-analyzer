#Extrai a pontuação dos IPs suspeito e país de origem,
#usando a API do abuseipdb
import os
import requests
from dotenv import load_dotenv

#Carrega o arquivo .env
load_dotenv()

def verificar_ip_abuseipdb(ip: str, api_key: str, dias: int = 90) -> dict | None:
    #Consulta o endereço IP na API v2 do abuseipdb.
    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {"Accept": "application/json", "Key": api_key}

    params = {
        "ipAddress": ip,
        "maxAgeInDays": dias,
        "verbose": "", #Nome completo do país na resposta
    }

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)

        #Logs de erros comuns
        if response.status_code == 401:
            print("\033[1;31m[Erro] Chave da API do AbuseIPDB inválida.\033[m")
            return None
        if response.status_code == 429:
            print("\033[1;31m[Aviso] Limite diário de consultas do AbuseIPDB atingido.\033[m")
            return None

        response.raise_for_status()
        dados = response.json().get("data", {})

        return {
            "ip": dados.get("ipAddress"),
            "score_abuso": dados.get("abuseConfidenceScore", 0), #Pontuação em porcentagem
            "total_denuncias": dados.get("totalReports", 0),
            "pais": dados.get("countryName", "Desconhecido"),
            "provedor": dados.get("isp", "N/A"),
            "eh_tor": dados.get("isTor", False),
        }

    except requests.exceptions.RequestException as e:
        print(f"\033[1;31m[Erro de conexão] Falha ao consultar o IP {ip}:\n{e}\033[m")
        return None

def obter_api_key() -> str:
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        raise ValueError(
            "\033[1;31mChave ABUSEIPDB_API_KEY não encontrada. Verifique seu arquivo .env.\033[m"
        )
    return api_key

def request_abuseipdb(ip) -> dict | None:
    try:
        chave = obter_api_key()
        #Teste do carregamento da chave:
        #print("\033[1;32mChave AbuseIPDB carregada com sucesso!\033[m")
        ip_suspeito = ip

        resultado = verificar_ip_abuseipdb(ip_suspeito, chave)
        if resultado:
            return resultado
    except ValueError as erro:
        print(f"\033[1;31m[Erro de configuração] {erro}\033[m")
        return None
