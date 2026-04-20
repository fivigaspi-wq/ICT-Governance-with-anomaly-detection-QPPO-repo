from django import forms
from django.core.exceptions import ValidationError
import ipaddress

from .models import BlockedIP, BlockedDomain


class BlockedIPForm(forms.ModelForm):
    """Form for adding and editing blocked IP addresses"""
    
    class Meta:
        model = BlockedIP
        fields = ['ip_address', 'reason', 'is_active']
        widgets = {
            'ip_address': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'e.g., 192.168.1.100 or 2001:db8::1'
            }),
            'reason': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'Reason for blocking this IP'
            }),
            'is_active': forms.CheckboxInput(attrs={
                'class': 'form-check-input'
            })
        }
    
    def clean_ip_address(self):
        """Validate that the IP address is valid"""
        ip_address = self.cleaned_data.get('ip_address')
        if ip_address:
            try:
                ipaddress.ip_address(ip_address)
            except ValueError:
                raise ValidationError("Invalid IP address format. Please enter a valid IPv4 or IPv6 address.")
        return ip_address


class BlockedDomainForm(forms.ModelForm):
    """Form for adding and editing blocked domains"""
    
    class Meta:
        model = BlockedDomain
        fields = ['domain', 'reason', 'is_active']
        widgets = {
            'domain': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'e.g., example.com or malicious-site.net'
            }),
            'reason': forms.TextInput(attrs={
                'class': 'form-control',
                'placeholder': 'Reason for blocking this domain'
            }),
            'is_active': forms.CheckboxInput(attrs={
                'class': 'form-check-input'
            })
        }
    
    def clean_domain(self):
        """Validate and normalize domain name"""
        domain = self.cleaned_data.get('domain')
        if domain:
            # Convert to lowercase and remove protocol/path
            domain = domain.lower().strip()
            if domain.startswith('http://'):
                domain = domain[7:]
            elif domain.startswith('https://'):
                domain = domain[8:]
            
            # Remove path after domain
            if '/' in domain:
                domain = domain.split('/')[0]
            
            # Remove port if present
            if ':' in domain:
                domain = domain.split(':')[0]
            
            # Basic domain validation
            if not domain or len(domain) < 3:
                raise ValidationError("Please enter a valid domain name.")
            
            if '..' in domain:
                raise ValidationError("Invalid domain name.")
        return domain


class BulkBlockIPForm(forms.Form):
    """Form for bulk blocking IP addresses"""
    ip_addresses = forms.CharField(
        widget=forms.Textarea(attrs={
            'class': 'form-control',
            'rows': 5,
            'placeholder': 'Enter one IP address per line:\n192.168.1.100\n10.0.0.50\n203.0.113.25'
        }),
        help_text="Enter one IP address per line. Invalid addresses will be skipped."
    )
    reason = forms.CharField(
        max_length=255,
        required=False,
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Reason for bulk blocking'
        })
    )
    
    def clean_ip_addresses(self):
        """Validate all IP addresses in the bulk input"""
        ip_text = self.cleaned_data.get('ip_addresses', '')
        valid_ips = []
        invalid_ips = []
        
        for line in ip_text.splitlines():
            ip = line.strip()
            if ip:
                try:
                    ipaddress.ip_address(ip)
                    valid_ips.append(ip)
                except ValueError:
                    invalid_ips.append(ip)
        
        if invalid_ips:
            raise ValidationError(
                f"The following IP addresses are invalid: {', '.join(invalid_ips[:5])}"
                + ("..." if len(invalid_ips) > 5 else "")
            )
        
        return valid_ips


class BulkBlockDomainForm(forms.Form):
    """Form for bulk blocking domains"""
    domains = forms.CharField(
        widget=forms.Textarea(attrs={
            'class': 'form-control',
            'rows': 5,
            'placeholder': 'Enter one domain per line:\nexample.com\nmalicious-site.net\nspam-domain.org'
        }),
        help_text="Enter one domain per line. Invalid domains will be skipped."
    )
    reason = forms.CharField(
        max_length=255,
        required=False,
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'Reason for bulk blocking'
        })
    )
    
    def clean_domains(self):
        """Validate all domains in the bulk input"""
        domain_text = self.cleaned_data.get('domains', '')
        valid_domains = []
        invalid_domains = []
        
        for line in domain_text.splitlines():
            domain = line.strip().lower()
            if domain:
                # Basic domain validation
                if len(domain) >= 3 and '.' in domain and '..' not in domain:
                    valid_domains.append(domain)
                else:
                    invalid_domains.append(domain)
        
        if invalid_domains:
            raise ValidationError(
                f"The following domains are invalid: {', '.join(invalid_domains[:5])}"
                + ("..." if len(invalid_domains) > 5 else "")
            )
        
        return valid_domains
