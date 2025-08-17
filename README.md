# SecureHashLine - File Integrity Monitoring System

A comprehensive file integrity monitoring system with advanced security features, real-time monitoring, and reporting capabilities.

## Features

- **Advanced Security**
  - Password strength meter
  - Rate limiting for login attempts
  - Account lockout after failed attempts
  - Password requirements enforcement
  - Two-factor authentication (2FA)

- **Real-time Monitoring**
  - File change detection
  - Size tracking
  - Change history
  - Statistics gathering

- **Reporting**
  - PDF report generation
  - Email notifications
  - Daily summary reports
  - Change history tracking

- **User Interface**
  - Modern GUI using CustomTkinter
  - System tray integration
  - Real-time status updates
  - Interactive dashboards

## Installation

1. Clone the repository:
```bash
git clone https://github.com/pratiklakkundi/SecureHashLine.git
cd SecureHashLine
```

2. Create a virtual environment:
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. Install dependencies:
```bash
pip install -r requirements.txt
```

## Configuration

1. Create a `.env` file in the project root:
```env
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASSWORD=your-app-password
EMAIL_FROM=your-email@gmail.com
EMAIL_TO=recipient@example.com
```

2. Configure monitoring settings in `config.json`:
```json
{
    "monitored_folders": [
        "path/to/folder1",
        "path/to/folder2"
    ],
    "excluded_patterns": [
        "*.tmp",
        "*.log"
    ],
    "report_settings": {
        "daily_report": true,
        "email_notifications": true
    }
}
```

## Usage

1. Start the application:
```bash
python src/main.py
```

2. Login with your credentials
3. Configure folders to monitor
4. View real-time monitoring status
5. Generate reports as needed

## Security Features

- **Password Requirements**
  - Minimum 8 characters
  - At least one uppercase letter
  - At least one lowercase letter
  - At least one digit
  - At least one special character

- **Login Protection**
  - Maximum 3 login attempts
  - 15-minute lockout after failed attempts
  - Password strength meter
  - 2FA support

## Monitoring Features

- Real-time file change detection
- File size tracking
- Change history
- Statistics gathering
- Customizable monitoring rules

## Reporting

- PDF report generation
- Email notifications
- Daily summary reports
- Change history tracking
- Customizable report formats

## Contributing

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Create a Pull Request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Acknowledgments

- CustomTkinter for the modern UI
- ReportLab for PDF generation
- Watchdog for file monitoring
- PyOTP for 2FA implementation 