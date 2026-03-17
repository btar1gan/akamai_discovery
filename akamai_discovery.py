#!/usr/bin/env python3
"""
Akamai WAF Origin Discovery Toolkit
Comprehensive tool for identifying origin servers behind Akamai WAF
For authorized security testing only

Usage: python3 akamai_discovery.py <domain>
"""

import requests
import dns.resolver
import ssl
import socket
import json
import time
import threading
from concurrent.futures import ThreadPoolExecutor
import subprocess
import re
from urllib.parse import urlparse
import hashlib
import argparse
from datetime import datetime

class AkamaiDiscovery:
    def __init__(self, target_domain, timeout=10, threads=50):
        self.target_domain = target_domain
        self.timeout = timeout
        self.threads = threads
        self.session = requests.Session()
        self.session.timeout = timeout
        self.results = {
            'potential_origins': [],
            'subdomains': [],
            'certificates': [],
            'dns_history': [],
            'fingerprints': {},
            'alternative_findings': []
        }
        
        # Comprehensive Akamai IP ranges (update these regularly)
        self.akamai_ranges = [
            # Original ranges
            '23.32.0.0/11', '23.64.0.0/14', '23.72.0.0/13',
            '2.16.0.0/13', '104.64.0.0/10', '184.24.0.0/13',
            '23.192.0.0/11', '23.224.0.0/12',
            # Extended Akamai ranges
            '45.60.0.0/14', '45.64.0.0/14', '96.7.0.0/16',
            '172.224.0.0/12', '184.24.0.0/13', '184.50.0.0/15',
            '23.0.0.0/12', '96.16.0.0/15', '2.16.0.0/13',
            '184.84.0.0/14', '23.192.0.0/11', '96.6.0.0/15',
            '184.26.0.0/15', '23.40.0.0/13', '96.17.0.0/16',
            '45.60.154.0/24', '45.60.158.0/24',  # Specific ranges found
            '104.94.0.0/15', '104.124.0.0/14', '72.246.0.0/15'
        ]
    
    def get_updated_akamai_ranges(self):
        """Try to fetch updated Akamai IP ranges from online sources"""
        print("[*] Attempting to fetch updated Akamai IP ranges...")
        
        # Try to get ranges from public sources
        sources = [
            "https://raw.githubusercontent.com/lord-alfred/ipranges/main/akamai/ipv4_merged.txt"
        ]
        
        additional_ranges = []
        
        for source in sources:
            try:
                response = self.session.get(source, timeout=10)
                if response.status_code == 200:
                    ranges = response.text.strip().split('\n')
                    additional_ranges.extend([r.strip() for r in ranges if '/' in r and r.strip()])
                    print(f"[+] Loaded {len(additional_ranges)} additional ranges from online source")
                    break
            except Exception as e:
                print(f"[!] Failed to fetch from {source}: {e}")
                continue
        
        if additional_ranges:
            # Remove duplicates
            unique_ranges = list(set(self.akamai_ranges + additional_ranges))
            self.akamai_ranges = unique_ranges
            print(f"[+] Updated Akamai ranges: {len(self.akamai_ranges)} total ranges")
        
        return additional_ranges
    
    def is_akamai_ip(self, ip):
        """Check if IP belongs to Akamai ranges"""
        import ipaddress
        
        try:
            ip_addr = ipaddress.ip_address(ip)
            
            # Check against known ranges
            for range_str in self.akamai_ranges:
                try:
                    if ip_addr in ipaddress.ip_network(range_str):
                        return True
                except ValueError:
                    continue
            
            # Additional check: reverse DNS lookup for Akamai patterns
            try:
                hostname = socket.gethostbyaddr(ip)[0]
                akamai_patterns = [
                    'akamai', 'edgesuite', 'akamaiedge', 'edgekey',
                    'akamaihd', 'akamaitechnologies', 'edgecast'
                ]
                hostname_lower = hostname.lower()
                for pattern in akamai_patterns:
                    if pattern in hostname_lower:
                        print(f"[!] Akamai detected via hostname: {hostname}")
                        return True
            except:
                pass
            
        except:
            pass
        return False
    
    def check_ip_ownership(self, ip):
        """Check IP ownership using ASN lookup"""
        try:
            # Try to get ASN info from online sources
            asn_sources = [
                f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,org,as,query"
            ]
            
            for source in asn_sources:
                try:
                    response = self.session.get(source, timeout=5)
                    if response.status_code == 200:
                        data = response.json()
                        if data.get('status') == 'success':
                            org = data.get('org', '').lower()
                            asn = data.get('as', '').lower()
                            
                            # Check for CDN indicators
                            cdn_indicators = [
                                'akamai', 'cloudflare', 'fastly', 'amazon', 'cloudfront',
                                'microsoft', 'google', 'edgecast', 'maxcdn', 'keycdn'
                            ]
                            
                            for indicator in cdn_indicators:
                                if indicator in org or indicator in asn:
                                    return {'is_cdn': True, 'provider': indicator, 'org': org}
                            
                            return {'is_cdn': False, 'provider': 'unknown', 'org': org}
                        
                except Exception as e:
                    continue
                    
        except:
            pass
        
        return {'is_cdn': 'unknown', 'provider': 'unknown', 'org': 'unknown'}
    
    def dns_historical_lookup(self):
        """Query DNS historical records"""
        print(f"[*] Checking DNS historical records for {self.target_domain}")
        
        # Multiple DNS resolvers to try
        resolvers = ['8.8.8.8', '1.1.1.1', '9.9.9.9', '208.67.222.222']
        historical_ips = set()
        
        for resolver_ip in resolvers:
            try:
                resolver = dns.resolver.Resolver()
                resolver.nameservers = [resolver_ip]
                answers = resolver.resolve(self.target_domain, 'A')
                for answer in answers:
                    ip = str(answer)
                    if not self.is_akamai_ip(ip):
                        historical_ips.add(ip)
                        print(f"[+] Non-Akamai IP found: {ip}")
                    else:
                        print(f"[!] Akamai IP detected and filtered: {ip}")
            except Exception as e:
                continue
        
        self.results['dns_history'] = list(historical_ips)
        return historical_ips
    
    def subdomain_enumeration(self):
        """Enumerate subdomains that might bypass WAF"""
        print(f"[*] Enumerating subdomains for {self.target_domain}")
        
        # Common subdomain prefixes
        common_subs = [
            'admin', 'api', 'app', 'staging', 'test', 'dev', 'beta',
            'internal', 'intranet', 'mail', 'ftp', 'cpanel', 'direct',
            'origin', 'www2', 'backend', 'server', 'old', 'new',
            'backup', 'temp', 'mobile', 'm', 'cms', 'blog'
        ]
        
        found_subs = []
        
        def check_subdomain(sub):
            subdomain = f"{sub}.{self.target_domain}"
            try:
                resolver = dns.resolver.Resolver()
                answers = resolver.resolve(subdomain, 'A')
                for answer in answers:
                    ip = str(answer)
                    if not self.is_akamai_ip(ip):
                        found_subs.append({'subdomain': subdomain, 'ip': ip})
                        print(f"[+] Subdomain bypass found: {subdomain} -> {ip}")
            except:
                pass
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            executor.map(check_subdomain, common_subs)
        
        self.results['subdomains'] = found_subs
        return found_subs
    
    def certificate_transparency_search(self):
        """Search Certificate Transparency logs"""
        print(f"[*] Searching Certificate Transparency logs for {self.target_domain}")
        
        ct_urls = [
            f"https://crt.sh/?q=%.{self.target_domain}&output=json"
        ]
        
        certificates = []
        
        for url in ct_urls:
            try:
                response = self.session.get(url, timeout=15)
                if response.status_code == 200:
                    data = response.json()
                    if isinstance(data, list):
                        certificates.extend(data)
            except Exception as e:
                print(f"[!] CT search error: {e}")
        
        # Extract unique domains from certificates
        unique_domains = set()
        for cert in certificates:
            if 'name_value' in cert:
                domains = cert['name_value'].split('\n')
                for domain in domains:
                    if self.target_domain in domain and domain != self.target_domain:
                        unique_domains.add(domain.strip())
        
        print(f"[+] Found {len(unique_domains)} related domains in CT logs")
        self.results['certificates'] = list(unique_domains)
        return unique_domains
    
    def alternative_discovery_methods(self):
        """Alternative methods for origin discovery"""
        print("[*] Running alternative discovery methods...")
        
        alternative_results = []
        
        # Method 1: Common backup/staging domains
        backup_patterns = [
            f"backup.{self.target_domain}",
            f"old.{self.target_domain}", 
            f"origin.{self.target_domain}",
            f"direct.{self.target_domain}",
        ]
        
        if '.' in self.target_domain:
            domain_parts = self.target_domain.split('.')
            if len(domain_parts) >= 2:
                base_domain = '.'.join(domain_parts[1:])
                backup_patterns.extend([
                    f"{domain_parts[0]}-backup.{base_domain}",
                    f"{domain_parts[0]}-origin.{base_domain}",
                ])
        
        for pattern in backup_patterns:
            try:
                resolver = dns.resolver.Resolver()
                answers = resolver.resolve(pattern, 'A')
                for answer in answers:
                    ip = str(answer)
                    if not self.is_akamai_ip(ip):
                        ownership = self.check_ip_ownership(ip)
                        alternative_results.append({
                            'method': 'backup_domain',
                            'domain': pattern,
                            'ip': ip,
                            'ownership': ownership
                        })
                        print(f"[+] Potential origin via backup domain: {pattern} -> {ip}")
            except:
                continue
        
        # Method 2: IPv6 enumeration
        try:
            resolver = dns.resolver.Resolver()
            answers = resolver.resolve(self.target_domain, 'AAAA')
            for answer in answers:
                ipv6 = str(answer)
                print(f"[+] IPv6 address found: {ipv6}")
                alternative_results.append({
                    'method': 'ipv6',
                    'ip': ipv6,
                    'type': 'ipv6'
                })
        except:
            pass
        
        self.results['alternative_findings'] = alternative_results
        return alternative_results
    
    def port_scan_verification(self, ip_list):
        """Verify potential origins by port scanning"""
        if not ip_list:
            print("[!] No IPs to verify")
            return []
            
        print(f"[*] Port scanning {len(ip_list)} potential origin IPs")
        
        common_ports = [80, 443, 8080, 8443, 8000, 8888, 9000]
        verified_origins = []
        
        def scan_port(ip, port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    # Try to get HTTP response
                    try:
                        if port in [443, 8443]:
                            url = f"https://{ip}:{port}"
                        else:
                            url = f"http://{ip}:{port}"
                        
                        response = self.session.get(url, 
                                                  headers={'Host': self.target_domain},
                                                  timeout=5, 
                                                  verify=False)
                        
                        if response.status_code < 500:
                            verified_origins.append({
                                'ip': ip, 
                                'port': port, 
                                'status': response.status_code,
                                'headers': dict(response.headers)
                            })
                            print(f"[+] Verified origin: {ip}:{port} (Status: {response.status_code})")
                    except:
                        pass
                sock.close()
            except:
                pass
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = []
            for ip in ip_list:
                for port in common_ports:
                    futures.append(executor.submit(scan_port, ip, port))
            
            for future in futures:
                future.result()
        
        self.results['potential_origins'] = verified_origins
        return verified_origins
    
    def response_fingerprinting(self, origins):
        """Compare response fingerprints between WAF and potential origins"""
        if not origins:
            print("[!] No origins to fingerprint")
            return []
            
        print("[*] Performing response fingerprinting analysis")
        
        # Get WAF response fingerprint
        waf_fingerprint = self.get_response_fingerprint(f"https://{self.target_domain}")
        
        fingerprint_matches = []
        
        for origin in origins:
            if origin['port'] in [443, 8443]:
                origin_url = f"https://{origin['ip']}:{origin['port']}"
            else:
                origin_url = f"http://{origin['ip']}:{origin['port']}"
            
            origin_fingerprint = self.get_response_fingerprint(origin_url)
            
            similarity = self.compare_fingerprints(waf_fingerprint, origin_fingerprint)
            
            if similarity > 0.7:  # 70% similarity threshold
                fingerprint_matches.append({
                    'origin': origin,
                    'similarity': similarity,
                    'fingerprint': origin_fingerprint
                })
                print(f"[+] High similarity match: {origin['ip']}:{origin['port']} ({similarity:.2%})")
        
        self.results['fingerprints'] = {
            'waf_fingerprint': waf_fingerprint,
            'matches': fingerprint_matches
        }
        
        return fingerprint_matches
    
    def get_response_fingerprint(self, url):
        """Generate response fingerprint"""
        fingerprint = {}
        
        try:
            response = self.session.get(url, 
                                      headers={'Host': self.target_domain},
                                      timeout=5, 
                                      verify=False)
            
            fingerprint['status_code'] = response.status_code
            fingerprint['server'] = response.headers.get('Server', '')
            fingerprint['content_type'] = response.headers.get('Content-Type', '')
            fingerprint['content_length'] = len(response.content)
            fingerprint['headers_hash'] = hashlib.md5(str(sorted(response.headers.items())).encode()).hexdigest()
            
            # Look for specific application signatures
            content = response.text.lower()
            title_match = re.search(r'<title>(.*?)</title>', content)
            fingerprint['title'] = title_match.group(1) if title_match else ''
            
            # Response timing
            fingerprint['response_time'] = response.elapsed.total_seconds()
            
        except Exception as e:
            fingerprint['error'] = str(e)
        
        return fingerprint
    
    def compare_fingerprints(self, fp1, fp2):
        """Compare two response fingerprints"""
        if 'error' in fp1 or 'error' in fp2:
            return 0.0
        
        matches = 0
        total = 0
        
        # Compare specific fields
        fields = ['server', 'content_type', 'title']
        for field in fields:
            total += 1
            if fp1.get(field, '').lower() == fp2.get(field, '').lower():
                matches += 1
        
        # Content length similarity
        total += 1
        len_diff = abs(fp1.get('content_length', 0) - fp2.get('content_length', 0))
        if len_diff < 100:  # Allow 100 byte difference
            matches += 1
        
        return matches / total if total > 0 else 0.0
    
    def shodan_search(self, api_key=None):
        """Search Shodan for potential origins (requires API key)"""
        if not api_key:
            print("[!] Shodan API key not provided, skipping Shodan search")
            return []
        
        print(f"[*] Searching Shodan for {self.target_domain}")
        
        try:
            import shodan
            api = shodan.Shodan(api_key)
            
            # Search for hostname
            results = api.search(f'hostname:{self.target_domain}')
            
            shodan_ips = []
            for result in results['matches']:
                ip = result['ip_str']
                if not self.is_akamai_ip(ip):
                    shodan_ips.append({
                        'ip': ip,
                        'port': result.get('port', 80),
                        'org': result.get('org', ''),
                        'hostnames': result.get('hostnames', [])
                    })
            
            print(f"[+] Found {len(shodan_ips)} potential origins via Shodan")
            return shodan_ips
            
        except ImportError:
            print("[!] Shodan library not installed: pip install shodan")
        except Exception as e:
            print(f"[!] Shodan search error: {e}")
        
        return []
    
    def run_full_discovery(self, shodan_key=None):
        """Run complete origin discovery process"""
        print(f"\n{'='*60}")
        print(f"Akamai Origin Discovery for: {self.target_domain}")
        print(f"{'='*60}")
        
        # Step 0: Update Akamai IP ranges
        self.get_updated_akamai_ranges()
        
        # Step 1: DNS Historical lookup
        historical_ips = self.dns_historical_lookup()
        
        # Step 2: Subdomain enumeration
        subdomain_results = self.subdomain_enumeration()
        
        # Step 3: Certificate Transparency search
        ct_domains = self.certificate_transparency_search()
        
        # Step 3.5: Alternative discovery methods
        alt_results = self.alternative_discovery_methods()
        
        # Step 4: Collect all potential IPs with ownership verification
        all_ips = set()
        verified_non_cdn_ips = set()
        
        # Check historical IPs
        for ip in historical_ips:
            ownership = self.check_ip_ownership(ip)
            if not ownership['is_cdn']:
                verified_non_cdn_ips.add(ip)
                print(f"[+] Verified non-CDN IP: {ip} (Org: {ownership['org']})")
            all_ips.add(ip)
        
        # Check subdomain IPs  
        for sub in subdomain_results:
            ip = sub['ip']
            ownership = self.check_ip_ownership(ip)
            if not ownership['is_cdn']:
                verified_non_cdn_ips.add(ip)
                print(f"[+] Verified non-CDN IP from subdomain: {ip} (Org: {ownership['org']})")
            all_ips.add(ip)
        
        # Add alternative discovery IPs
        for alt in alt_results:
            if 'ip' in alt and alt['ip'] not in all_ips:
                all_ips.add(alt['ip'])
                if not alt.get('ownership', {}).get('is_cdn', True):
                    verified_non_cdn_ips.add(alt['ip'])
        
        # Step 5: Shodan search
        if shodan_key:
            shodan_results = self.shodan_search(shodan_key)
            for result in shodan_results:
                all_ips.add(result['ip'])
                verified_non_cdn_ips.add(result['ip'])
        
        print(f"\n[*] Total unique IPs to verify: {len(all_ips)}")
        print(f"[*] Verified non-CDN IPs: {len(verified_non_cdn_ips)}")
        
        # Step 6: Port scan verification (prioritize non-CDN IPs)
        target_ips = list(verified_non_cdn_ips) if verified_non_cdn_ips else list(all_ips)
        
        if target_ips:
            verified_origins = self.port_scan_verification(target_ips)
            
            # Step 7: Response fingerprinting
            fingerprint_matches = self.response_fingerprinting(verified_origins)
            
            # Final results
            print(f"\n{'='*60}")
            print("DISCOVERY RESULTS")
            print(f"{'='*60}")
            
            if fingerprint_matches:
                print(f"\n[+] HIGH CONFIDENCE ORIGINS:")
                for match in fingerprint_matches:
                    origin = match['origin']
                    print(f"    {origin['ip']}:{origin['port']} (Similarity: {match['similarity']:.2%})")
            
            if verified_origins:
                print(f"\n[+] ALL VERIFIED ORIGINS:")
                for origin in verified_origins:
                    print(f"    {origin['ip']}:{origin['port']} (Status: {origin['status']})")
            else:
                print("\n[!] No origin servers found - target may be fully hosted on Akamai")
            
            # Save results
            self.save_results()
        else:
            print("\n[!] No potential origin IPs found after filtering CDN addresses")
        
        return self.results
    
    def save_results(self):
        """Save results to JSON file"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"akamai_discovery_{self.target_domain}_{timestamp}.json"
        
        with open(filename, 'w') as f:
            json.dump(self.results, f, indent=2, default=str)
        
        print(f"\n[*] Results saved to: {filename}")

def main():
    parser = argparse.ArgumentParser(description='Akamai WAF Origin Discovery Tool')
    parser.add_argument('domain', help='Target domain behind Akamai WAF')
    parser.add_argument('--timeout', type=int, default=10, help='Request timeout (default: 10)')
    parser.add_argument('--threads', type=int, default=50, help='Number of threads (default: 50)')
    parser.add_argument('--shodan-key', help='Shodan API key for enhanced discovery')
    
    args = parser.parse_args()
    
    try:
        discovery = AkamaiDiscovery(args.domain, args.timeout, args.threads)
        results = discovery.run_full_discovery(args.shodan_key)
        
    except KeyboardInterrupt:
        print("\n[!] Discovery interrupted by user")
    except Exception as e:
        print(f"[!] Error during discovery: {e}")

if __name__ == "__main__":
    main()