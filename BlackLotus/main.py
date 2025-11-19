import time
import json
import random
import urllib.request
import requests
import argparse
import urllib.parse
import os
from bs4 import BeautifulSoup
from datetime import datetime

class Scraper:
    def __init__(self, dork_wordlist=r'search-dork.txt'):
        self.result = {}
        self.dork_wordlist = dork_wordlist
        self.parser = argparse.ArgumentParser(description='Available Commands for [ BlackLotus ]')
        self.auth_file = r'\db\AUTH_KEY.json'
        self.auth_token = None
        
        # Define common file extensions for sensitive files
        self.file_extensions = [
            'xml', 'json', 'properties', 'sql', 'txt', 'log', 'tmp', 
            'backup', 'bak', 'enc', 'yml', 'yaml', 'toml', 'ini', 
            'config', 'conf', 'cfg', 'env', 'envrc', 'prod', 
            'secret', 'private', 'key'
        ]
        
        # Define common key names for sensitive data
        self.key_names = [
            'access_key', 'secret_key', 'access_token', 'api_key', 
            'apikey', 'api_secret', 'apiSecret', 'app_secret',
            'application_key', 'app_key', 'appkey', 'auth_token',
            'authsecret', 'client_secret', 'client_id', 'security_token',
            'session_token', 'private_key', 'secret_token', 'bearer_token'
        ]

    def banner(self):
        print("")      
        print("\t\t"r"___  _    ____ ____ _  _  _    ____ ___ _  _ ____    v1.0") 
        print("\t\t"r"|__] |    |__| |    |_/   |    |  |  |  |  | [__  ")
        print("\t\t"r"|__] |___ |  | |___ | \_  |___ |__|  |  |__| ___] ")
        print("")

    def load_auth_token(self):
        """Load GitHub auth token from file or prompt user"""
        try:
            if os.path.exists(self.auth_file):
                with open(self.auth_file, 'r') as f:
                    auth_data = json.load(f)
                    self.auth_token = auth_data.get('auth_token')
                    if self.auth_token:
                        # Test if token is valid
                        headers = {
                            "Authorization": f"token {self.auth_token}",
                            "Accept": "application/vnd.github.v3+json"
                        }
                        test_url = "https://api.github.com/user"
                        req = urllib.request.Request(test_url, headers=headers)
                        try:
                            urllib.request.urlopen(req)
                            print("[INFO] Using existing GitHub token")
                            return True
                        except urllib.error.HTTPError:
                            print("[WARN] Existing token is invalid")
                            self.auth_token = None
        except Exception as e:
            print(f"[WARN] Error loading auth token: {str(e)}")
            self.auth_token = None

        # If no valid token found, prompt user
        self.user_auth()
        return True

    def user_auth(self):
        """Asks for github access token from user to access github search engine feature"""
        self.auth_token = input("Enter Github auth token: ").strip()
        auth_struct = {
            "auth_token": self.auth_token
        }
        try:
            os.makedirs(os.path.dirname(self.auth_file), exist_ok=True)
            with open(self.auth_file, 'w') as f:
                json.dump(auth_struct, f, indent=4)
                print(f"[INFO] Auth token saved to AUTH_KEY.json")
        except Exception as e:
            print(f"[ERR] Failed to save auth token: {str(e)}")

    def search_tokens(self, query):
        """Search for exposed tokens"""
        for ext in self.file_extensions:
            for key in self.key_names:
                dork = f'filename:*.{ext} "{key}"'
                search_query = f"{dork} {query}".strip()
                self.search_engine(search_query)
                time.sleep(2)  # Avoid rate limiting

    def search_api(self, query, custom_dorks=None):
        """Search for exposed APIs"""
        # If custom dorks are supplied, use them and skip inbuilt dorks
        if custom_dorks:
            for dork in custom_dorks:
                search_query = f"{dork} {query}".strip()
                print(f"[DORK] {search_query}")     # <-- add this
                self.search_engine(search_query)
                time.sleep(2)
            return


        # Default internal dorks
        api_dorks = [
            f'filename:*.{ext} "api" OR "endpoint" OR "url"'
            for ext in ['json', 'yaml', 'yml', 'properties', 'config', 'env']
        ]
        api_dorks.extend([
            'filename:swagger.json',
            'filename:api.yaml',
            'filename:openapi.json',
            'filename:.env "API_URL"',
            'filename:*api*.json',
            'filename:*swagger*',
            'filename:*openapi*'
        ])

        for dork in api_dorks:
            search_query = f"{dork} {query}".strip()
            self.search_engine(search_query)
            time.sleep(2)


    def search_env_files(self, query):
        """Search for environment and config files"""
        env_dorks = []
        for ext in ['env', 'conf', 'cfg', 'ini', 'properties', 'config', 'yaml', 'yml', 'json']:
            env_dorks.append(f'filename:*.{ext}')
            # Add specific patterns for each extension
            for key in self.key_names:
                env_dorks.append(f'filename:*.{ext} "{key}"')
        
        for dork in env_dorks:
            search_query = f"{dork} {query}".strip()
            self.search_engine(search_query)
            time.sleep(2)

    def search_credentials(self, query):
        """Search for database credentials"""
        cred_patterns = [
            'password', 'passwd', 'pwd', 'auth', 'credentials', 'database',
            'db_', 'mysql', 'postgresql', 'mongodb', 'oracle', 'sqlite'
        ]
        
        for ext in self.file_extensions:
            for pattern in cred_patterns:
                dork = f'filename:*.{ext} "{pattern}"'
                search_query = f"{dork} {query}".strip()
                self.search_engine(search_query)
                time.sleep(2)

    def search_keys(self, query):
        """Search for private keys"""
        key_dorks = [
            'filename:*.pem',
            'filename:*.key',
            'filename:id_rsa',
            'filename:*.pkcs12',
            'filename:*.p12',
            'filename:*.pfx',
            'filename:*.cer',
            'filename:*.der',
            'filename:*.crt',
            'filename:*.csr',
            'extension:pem private',
            'extension:key private',
            '"BEGIN PRIVATE KEY"',
            '"BEGIN RSA PRIVATE KEY"',
            '"BEGIN DSA PRIVATE KEY"',
            '"BEGIN EC PRIVATE KEY"',
            '"BEGIN OPENSSH PRIVATE KEY"'
        ]
        
        for dork in key_dorks:
            search_query = f"{dork} {query}".strip()
            self.search_engine(search_query)
            time.sleep(2)
    
    def arg_commands(self):
        """Available command line arguments"""
        self.parser.add_argument('--token', help='Fetch exposed tokens, including jwt tokens')
        self.parser.add_argument('--api', help='Fetch exposed api')
        self.parser.add_argument('-e', help='Fetch .env,config.json,etc files')
        self.parser.add_argument('--cred', help='Fetch DB credentials')
        self.parser.add_argument('--key', help='Fetch Private keys like ssh,rsa,tls/ssl')
        self.parser.add_argument('--proxy', help='Use proxy from a given file')
        self.parser.add_argument('-w', '--wordlist', help='Use custom dork list from a given file')
        self.parser.add_argument('-o', '--output', help='Save to output file')

        return self.parser.parse_args()

    def proxies(self, proxy_file):
        try:
            with open(proxy_file, 'r') as f:
                proxies = [line.strip() for line in f if line.strip()]
            return proxies
        except Exception as e:
            print(f"[ERR] Failed to load proxies: {str(e)}")
            return []

    def scrape_with_proxies(self, url, proxy):
        proxies = {
            "http": proxy,
            "https": proxy,
        }
        try:
            response = requests.get(url, proxies=proxies, timeout=10)
            return response.status_code, response.text[:100]
        except Exception as e:
            return None, str(e)

    def run(self):
        if not self.load_auth_token():
            print("[ERR] GitHub authentication required")
            return

        args = self.arg_commands()
        
        if args.token:
            print(f"[INFO] Trying to fetch {args.token} token")
            self.search_tokens(args.token)

        if args.api:
            custom_dorks = None
            if args.wordlist:
                with open(args.wordlist, 'r') as f:
                    custom_dorks = [line.strip() for line in f if line.strip()]

            print(f"[INFO] Trying to fetch {args.api} api")
            self.search_api(args.api, custom_dorks)

            
        if args.e:
            print(f"[INFO] Trying to fetch .env,config.json,etc files")
            self.search_env_files(args.e)
            
        if args.key:
            print(f"[INFO] Trying to fetch {args.key} keys")
            self.search_keys(args.key)
        
        if args.cred:
            print(f"[INFO] Trying to fetch {args.cred} credentials")
            self.search_credentials(args.cred)

        if args.wordlist:
            try:
                with open(args.wordlist, 'r') as f:
                    custom_dorks = [line.strip() for line in f if line.strip()]
                    for dork in custom_dorks:
                        self.search_engine(dork)
                        time.sleep(2)
            except FileNotFoundError:
                print(f"[ERR] Error file {args.wordlist} not found!")

        if args.proxy:
            print(f"[INFO] Using proxies from {args.proxy}")
            proxies = self.proxies(args.proxy)
            if proxies:
                print(f"[INFO] Loaded {len(proxies)} proxies")
                for proxy in proxies:
                    print(f"[INFO] Testing proxy: {proxy}")
                    status, _ = self.scrape_with_proxies("https://api.github.com", proxy)
                    if status == 200:
                        print(f"[INFO] Proxy {proxy} is working")
                    else:
                        print(f"[WARN] Proxy {proxy} failed")

        if args.output:
            try:
                with open(args.output, 'w') as f:
                    json.dump(self.result, f, indent=4)
                print(f"[INFO] Output saved to {args.output}")
            except Exception as err:
                print(f"[ERR] Failed to save result: {str(err)}")

    def search_engine(self, query):
        """Function for accessing github search engine feature"""
        encoded_query = urllib.parse.quote(query)
        url = f"https://api.github.com/search/code?q={encoded_query}"

        headers = {
            "Authorization": f"token {self.auth_token}",
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "BlackLotus-Scanner/2.0 (+https://github.com/G0dVai/BlackLotus)"
        }

        req = urllib.request.Request(url, headers=headers)
        

        try:
            with urllib.request.urlopen(req) as response:
                data = json.loads(response.read().decode())

                print(f"\nFound {data['total_count']} results for query: {query}\n")

                for item in data['items'][:10]:
                    print(f"\nFile: {item['path']}")
                    print(f"Repository: {item['repository']['full_name']}")
                    print(f"URL: {item['html_url']}")
                    
                    if query not in self.result:
                        self.result[query] = []
                    self.result[query].append({
                        'path': item['path'],
                        'repo': item['repository']['full_name'],
                        'url': item['html_url'],
                        'timestamp': datetime.now().isoformat()
                    })
                    
                    print("-" * 100)
                    
        except urllib.error.HTTPError as e:
            print(f"[ERR] Error: {e.code} - {e.reason}")
            if e.code == 403:
                print("[INFO] Rate limit exceeded. Please wait before trying again")
            elif e.code == 401:
                print("[INFO] Authentication failed. Please check your GitHub token")
        except Exception as e:
            print(f"[ERR] An error occurred: {e}")

if __name__ == '__main__':
    scraper = Scraper()
    scraper.banner()
    scraper.run()