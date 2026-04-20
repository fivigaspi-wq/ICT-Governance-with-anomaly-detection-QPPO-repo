from django.core.management.base import BaseCommand
from core.models import BlockedDomain
from core.utils import add_to_hosts_file, remove_from_hosts_file, flush_dns


class Command(BaseCommand):
    help = 'Sync blocked domains with the system hosts file'

    def add_arguments(self, parser):
        parser.add_argument(
            '--force',
            action='store_true',
            help='Force update all domains (remove and re-add)',
        )

    def handle(self, *args, **options):
        self.stdout.write(self.style.SUCCESS('Starting domain synchronization...'))
        
        # Get all active blocked domains from database
        active_domains = BlockedDomain.objects.filter(is_active=True).values_list('domain', flat=True)
        
        # Add all active domains to hosts file
        added_count = 0
        failed_count = 0
        
        for domain in active_domains:
            success, message = add_to_hosts_file(domain)
            if success:
                added_count += 1
                self.stdout.write(self.style.SUCCESS(f'✓ {domain}: {message}'))
            else:
                failed_count += 1
                self.stdout.write(self.style.WARNING(f'✗ {domain}: {message}'))
        
        # Flush DNS to apply changes
        flush_success, flush_message = flush_dns()
        if flush_success:
            self.stdout.write(self.style.SUCCESS(f'DNS flushed: {flush_message}'))
        else:
            self.stdout.write(self.style.WARNING(f'DNS flush failed: {flush_message}'))
        
        # Summary
        self.stdout.write('\n' + '='*50)
        self.stdout.write(self.style.SUCCESS(f'Synchronization complete:'))
        self.stdout.write(f'  • Total active domains: {len(active_domains)}')
        self.stdout.write(f'  • Successfully added: {added_count}')
        self.stdout.write(f'  • Failed: {failed_count}')
        
        if failed_count > 0:
            self.stdout.write(self.style.WARNING('\nNote: Some domains failed to update. This may require administrator privileges.'))
            self.stdout.write(self.style.WARNING('Run this command as administrator or manually edit the hosts file.'))
        
        self.stdout.write(self.style.SUCCESS('Done!'))
