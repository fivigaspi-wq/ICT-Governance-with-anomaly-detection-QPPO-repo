import os
import platform
import subprocess
from pathlib import Path

def add_to_hosts_file(domain, redirect_ip="127.0.0.1"):
    """
    Add a domain to the hosts file to block it.
    This requires administrator privileges.
    """
    system = platform.system()
    
    if system == "Windows":
        hosts_path = Path(r"C:\Windows\System32\drivers\etc\hosts")
    elif system == "Linux" or system == "Darwin":  # macOS
        hosts_path = Path("/etc/hosts")
    else:
        raise OSError(f"Unsupported operating system: {system}")
    
    try:
        # Read current hosts file
        with open(hosts_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Check if domain is already blocked
        if domain in content:
            return False, f"Domain {domain} is already in hosts file"
        
        # Add entry
        entry = f"\n{redirect_ip} {domain} www.{domain}\n"
        with open(hosts_path, 'a', encoding='utf-8') as f:
            f.write(entry)
        
        return True, f"Successfully blocked {domain}"
        
    except PermissionError:
        return False, "Administrator privileges required to modify hosts file"
    except Exception as e:
        return False, f"Error modifying hosts file: {str(e)}"

def remove_from_hosts_file(domain):
    """
    Remove a domain from the hosts file to unblock it.
    This requires administrator privileges.
    """
    system = platform.system()
    
    if system == "Windows":
        hosts_path = Path(r"C:\Windows\System32\drivers\etc\hosts")
    elif system == "Linux" or system == "Darwin":  # macOS
        hosts_path = Path("/etc/hosts")
    else:
        raise OSError(f"Unsupported operating system: {system}")
    
    try:
        # Read current hosts file
        with open(hosts_path, 'r', encoding='utf-8') as f:
            lines = f.readlines()
        
        # Filter out lines containing the domain
        filtered_lines = []
        removed_count = 0
        for line in lines:
            if domain not in line or line.strip().startswith('#'):
                filtered_lines.append(line)
            else:
                removed_count += 1
        
        if removed_count == 0:
            return False, f"Domain {domain} not found in hosts file"
        
        # Write back filtered content
        with open(hosts_path, 'w', encoding='utf-8') as f:
            f.writelines(filtered_lines)
        
        return True, f"Successfully unblocked {domain} (removed {removed_count} entries)"
        
    except PermissionError:
        return False, "Administrator privileges required to modify hosts file"
    except Exception as e:
        return False, f"Error modifying hosts file: {str(e)}"

def flush_dns():
    """Flush DNS cache to apply hosts file changes immediately"""
    system = platform.system()
    
    try:
        if system == "Windows":
            subprocess.run(['ipconfig', '/flushdns'], check=True, capture_output=True)
        elif system == "Linux":
            subprocess.run(['sudo', 'systemctl', 'restart', 'systemd-resolved'], check=True, capture_output=True)
        elif system == "Darwin":  # macOS
            subprocess.run(['sudo', 'dscacheutil', '-flushcache'], check=True, capture_output=True)
        
        return True, "DNS cache flushed successfully"
    except subprocess.CalledProcessError as e:
        return False, f"Failed to flush DNS: {str(e)}"
    except Exception as e:
        return False, f"Error flushing DNS: {str(e)}"
