from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from assets.models import AssetReport


class Command(BaseCommand):
    help = "Seed initial admin, field users, and sample AssetReport data."

    def handle(self, *args, **options):
        User = get_user_model()

        admin_username = "admin"
        admin_password = "admin123"

        admin_user, created = User.objects.get_or_create(
            username=admin_username,
            defaults={
                "first_name": "System",
                "last_name": "Administrator",
                "role": User.ROLE_ADMIN,
                "is_staff": True,
                "is_superuser": True,
            },
        )
        if created:
            admin_user.set_password(admin_password)
            admin_user.save()
            self.stdout.write(self.style.SUCCESS(f"Created admin user '{admin_username}'"))
        else:
            self.stdout.write(self.style.WARNING(f"Admin user '{admin_username}' already exists"))

        field_users = []
        for i in range(1, 6):
            username = f"user{i}"
            user_defaults = {
                "first_name": f"Field",
                "last_name": f"User{i}",
                "role": User.ROLE_USER,
                "division_office": f"Division {i}",
                "section": f"Section {i}",
            }
            user, created = User.objects.get_or_create(username=username, defaults=user_defaults)
            if created:
                user.set_password("user123")
                user.save()
                self.stdout.write(self.style.SUCCESS(f"Created field user '{username}'"))
            else:
                self.stdout.write(self.style.WARNING(f"Field user '{username}' already exists"))
            field_users.append(user)

        if not field_users:
            self.stdout.write(self.style.ERROR("No field users available; skipping AssetReport seeding"))
            return

        if AssetReport.objects.exists():
            self.stdout.write(self.style.WARNING("AssetReport data already exists; skipping sample seeding"))
            return

        sample_specs = [
            {
                "unit_name": "Desktop Unit A",
                "computer_type": AssetReport.COMPUTER_DESKTOP,
                "division_office": "IT Management Division",
                "section": "Infrastructure Section",
                "os": "Windows 10 Pro 64-bit",
                "pnp_certified_is": "e-Blotter, e-Rogue",
                "antivirus": "Licensed Windows Defender",
                "office_productivity": "MS Office 2019 Pro Plus",
                "other_is": "PNP Email, File Sharing",
                "processor_series": "Intel Core i5",
                "processor_speed": "3.2 GHz",
                "memory_frequency": "2666 MHz",
                "memory_capacity": "16 GB",
                "hdd_connector": "SATA",
                "hdd_size": "1 TB HDD",
                "graphics_adapter": "Integrated Intel UHD Graphics",
                "vram_capacity": "Shared 1 GB",
                "monitor_type": "LED",
                "monitor_size": "22 inch",
                "acquisition_type": AssetReport.ACQ_ISSUED,
                "year_acquired": "2021",
                "remarks": AssetReport.REMARKS_OPERATIONAL,
                "serial_number": "DESK-A-2021-0001",
                "issued_to": "PO1 Juan Dela Cruz",
                "viber_number": "0917-000-0001",
                "cybereason_status": AssetReport.CYB_INSTALLED,
                "status": AssetReport.STATUS_SUBMITTED,
            },
            {
                "unit_name": "Laptop Unit B",
                "computer_type": AssetReport.COMPUTER_LAPTOP,
                "division_office": "Operations Division",
                "section": "Field Ops Section",
                "os": "Windows 11 Pro 64-bit",
                "pnp_certified_is": "e-Blotter",
                "antivirus": "Licensed Endpoint Protection",
                "office_productivity": "MS Office 365",
                "other_is": "VPN Client",
                "processor_series": "Intel Core i7",
                "processor_speed": "2.8 GHz",
                "memory_frequency": "3200 MHz",
                "memory_capacity": "16 GB",
                "hdd_connector": "NVMe",
                "hdd_size": "512 GB SSD",
                "graphics_adapter": "NVIDIA MX250",
                "vram_capacity": "2 GB",
                "monitor_type": "LED",
                "monitor_size": "14 inch",
                "acquisition_type": AssetReport.ACQ_PURCHASED,
                "year_acquired": "2022",
                "remarks": AssetReport.REMARKS_OPERATIONAL,
                "serial_number": "LAPT-B-2022-0002",
                "issued_to": "PCpl Maria Santos",
                "viber_number": "0917-000-0002",
                "cybereason_status": AssetReport.CYB_INSTALLED,
                "status": AssetReport.STATUS_REVIEWED,
            },
            {
                "unit_name": "Desktop Unit C",
                "computer_type": AssetReport.COMPUTER_DESKTOP,
                "division_office": "Logistics Division",
                "section": "Supply Section",
                "os": "Windows 10 Pro 64-bit",
                "pnp_certified_is": "Inventory System",
                "antivirus": "Licensed Windows Defender",
                "office_productivity": "LibreOffice",
                "other_is": "",
                "processor_series": "Intel Core i3",
                "processor_speed": "3.0 GHz",
                "memory_frequency": "2400 MHz",
                "memory_capacity": "8 GB",
                "hdd_connector": "SATA",
                "hdd_size": "500 GB HDD",
                "graphics_adapter": "Integrated Intel HD Graphics",
                "vram_capacity": "Shared 512 MB",
                "monitor_type": "LCD",
                "monitor_size": "19 inch",
                "acquisition_type": AssetReport.ACQ_ISSUED,
                "year_acquired": "2018",
                "remarks": AssetReport.REMARKS_FOR_REPAIR,
                "serial_number": "DESK-C-2018-0003",
                "issued_to": "SPO1 Ricardo Reyes",
                "viber_number": "0917-000-0003",
                "cybereason_status": AssetReport.CYB_NOT_INSTALLED,
                "status": AssetReport.STATUS_SUBMITTED,
            },
            {
                "unit_name": "Laptop Unit D",
                "computer_type": AssetReport.COMPUTER_LAPTOP,
                "division_office": "Investigation Division",
                "section": "Cybercrime Section",
                "os": "Windows 11 Pro 64-bit",
                "pnp_certified_is": "Cyber Investigation Suite",
                "antivirus": "Licensed Endpoint Protection",
                "office_productivity": "MS Office 2019 Pro Plus",
                "other_is": "Forensics Tools",
                "processor_series": "Intel Core i9",
                "processor_speed": "3.5 GHz",
                "memory_frequency": "3200 MHz",
                "memory_capacity": "32 GB",
                "hdd_connector": "NVMe",
                "hdd_size": "1 TB SSD",
                "graphics_adapter": "NVIDIA RTX 3060",
                "vram_capacity": "6 GB",
                "monitor_type": "LED",
                "monitor_size": "15.6 inch",
                "acquisition_type": AssetReport.ACQ_PURCHASED,
                "year_acquired": "2023",
                "remarks": AssetReport.REMARKS_OPERATIONAL,
                "serial_number": "LAPT-D-2023-0004",
                "issued_to": "PI Jose Ramirez",
                "viber_number": "0917-000-0004",
                "cybereason_status": AssetReport.CYB_INSTALLED,
                "status": AssetReport.STATUS_SUBMITTED,
            },
        ]

        created_count = 0
        for idx, spec in enumerate(sample_specs):
            submitted_by = field_users[idx % len(field_users)]
            AssetReport.objects.create(submitted_by=submitted_by, **spec)
            created_count += 1

        self.stdout.write(self.style.SUCCESS(f"Created {created_count} sample AssetReport records"))

