# 📚 Secure E-Learning Website

A comprehensive Django-based e-learning platform developed as a course project for Secure Software Development, with integrated security principles throughout the Software Development Life Cycle. The system provides role-based access control for Students, Instructors, and Admin, offering a complete solution for managing online courses, assignments, secure payment processing, and student progress tracking while ensuring confidentiality, integrity, and availability of all sensitive data.

## Authors

- **Author 1:** Toqa Al-Hiji
- **Author 2:** Eman Abdullah M. Alghamdi
- **Co-Author 3:** Ahmed Alnazer

## 📋 Table of Contents

- [Security Features](#security-features)
- [Features](#features)
- [Tech Stack](#tech-stack)
- [System Requirements](#system-requirements)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Project Structure](#project-structure)
- [User Roles](#user-roles)
- [API Endpoints](#api-endpoints)
- [Security Measures Implemented](#security-measures-implemented)
- [Testing](#testing)
- [Known Issues](#known-issues)
- [Future Enhancements](#future-enhancements)

## 🔒 Security Features

The platform embeds security principles across all stages of development, implementing:

- **Authentication and Authorization**: Multi-factor authentication for privileged users, role-based access control enforcing least privilege and separation of duties principles
- **Data Protection**: SHA-256 hashing for credentials, AES encryption for sensitive data, secure session management with timeout enforcement
- **Input Validation**: Parameterized queries preventing SQL injection, output encoding preventing cross-site scripting attacks
- **Secure Deployment**: Environment-specific configurations, comprehensive logging, and continuous monitoring capabilities

## ✨ Features

### 👨‍🎓 Student Module
1. Secure user registration with password strength enforcement
2. Browse available courses with detailed information
3. Enroll in courses with integrated secure payment processing
4. Protected payment processing for course fees
5. View course details and learning materials
6. Submit assignments through secure file upload
7. Provide course feedback and ratings
8. View grades and instructor feedback securely

### 👨‍🏫 Instructor Module
1. Secure instructor registration with identity verification
2. View assigned courses and enrolled students with access controls
3. Monitor enrolled student lists and progress
4. Create and manage assignments securely
5. Review and grade student submissions with feedback
6. Mark student attendance with proper authorization
7. Update student progress metrics
8. Monitor class performance through secure dashboards

### 👨‍💼 Manager Module
1. Comprehensive dashboard with security analytics
2. Course management with proper authorization controls
3. Assign instructors to courses following separation of duties
4. Monitor all courses with audit trail capabilities
5. Manage payment records with encryption and access controls
6. Generate secure reports with sensitive data protection
7. User management with role-based permission assignment

## 🛠 Tech Stack

- **Backend**: Django 4.2+ with built-in security protections against XSS, CSRF, and SQL injection
- **Frontend**: HTML5, CSS3, Bootstrap 5.3 for responsive secure interfaces
- **Database**: SQLite for development, PostgreSQL for production with encryption at rest
- **Authentication**: Django Authentication System with custom role-based extensions
- **Security Libraries**: Django Allauth for comprehensive authentication, JWT for stateless API authentication, Python cryptography library for AES encryption
- **File Handling**: Django File Upload with Pillow, restricted file type validation and size limits
- **Icons**: Font Awesome 6 for intuitive interface elements

## 💻 System Requirements

- Python 3.8 or higher for secure coding practices support
- pip package manager for dependency management
- Virtual environment for isolated secure development
- 2GB RAM minimum for production deployment
- 500MB free disk space for application and logs
- HTTPS certificate for production deployment

## 📦 Installation

```bash
# Create and activate virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Apply database migrations
python manage.py migrate

#  superuser for manager access

# Run development server
python manage.py runserver
```
``

## 📖 Usage

### For Students

User name: amal
Password: amal12345

1. **Register**: Navigate to `/student/register/` and create account with strong password
2. **Login**: Use credentials at `/login/` with optional multi-factor authentication
3. **Browse Courses**: View available courses on the secure home page
4. **Enroll**: Click "Enroll Now" on desired courses to initiate secure enrollment
5. **Make Payment**: Complete payment process through encrypted payment forms
6. **Access Content**: View courses, assignments, and progress after payment verification
7. **Submit Work**: Upload assignments securely before due dates
8. **Give Feedback**: Rate and review completed courses through authenticated forms

### For Instructors

User name: Instructor
Password: Ali@12345

1. **Register**: Navigate to `/Instructor/register/` with instructor verification
2. **Dashboard**: Access secure Instructor dashboard at `/Instructor/dashboard/`
3. **Create Assignments**: Add assignments for your courses with proper authorization
4. **Grade Submissions**: Review and grade student work through secure interfaces
5. **Mark Attendance**: Record student attendance with audit trail
6. **Update Progress**: Track and update student progress with role-based permissions

### For Adminstrator 



http://127.0.0.1:8000/admin/login/

User name: admin
Password: admin@12345

1. **Login**: Use admin credentials at `/login/` with mandatory multi-factor authentication
2. **Dashboard**: Access secure manager dashboard at `/manager/dashboard/`
3. **Add Courses**: Create new courses with details and fee structures
4. **Assign Instructors**: Allocate instructors to courses with separation of duties
5. **Monitor Performance**: View analytics and security reports
6. **Manage Payments**: Update and track encrypted payment records

## 📁 Project Structure

```
Secure_E_Learning_platform/
│
├── Secure_E_Learning_platform/          # Project settings with security configurations
│   ├── __init__.py
│   ├── settings.py               # Main settings with security middleware
│   ├── urls.py                   # Project URLs with access controls
│   ├── wsgi.py
│   └── asgi.py
│
├── Secure_E_Learning_app/               # Main application with security implementations
│   ├── migrations/               # Database migrations
│   ├── templates/                # Secure HTML templates with output encoding
│   │   ├── base.html
│   │   ├── home.html
│   │   ├── registration/
│   │   │   ├── login.html
│   │   │   ├── student_register.html
│   │   │   └── Instructor_register.html
│   │   ├── student/              # Student templates with role checks
│   │   ├── Instructor/           # Instructor templates with authorization
│   │   └── manager/              # Manager templates with admin controls
│   ├── __init__.py
│   ├── admin.py                  # Admin configuration with security
│   ├── models.py                 # Database models with encryption fields
│   ├── forms.py                  # Form definitions with input validation
│   ├── views.py                  # View functions with permission checks
│   ├── urls.py                   # App URLs with access restrictions
│   └── tests.py                  # Unit tests including security tests
│
├── static/                       # Static files with secure headers
├── media/                        # User uploaded files with virus scanning
│   ├── profiles/                 # Profile pictures with validation
│   └── submissions/              # Assignment submissions with size limits
│
├── manage.py                     # Django management script
├── requirements.txt              # Python dependencies with security libraries
├── .env                          # Environment variables for secrets
├── .gitignore                    # Git ignore rules for security
└── README.md                     # This file with security documentation
```

## 👥 User Roles and Permissions

### Student
- **Permissions**: Enroll in courses, submit assignments, view own progress, give feedback
- **Access Level**: Strictly limited to own enrollment data with row-level security
- **Registration**: Public registration available with email verification
- **Security Controls**: Password strength enforcement, session timeout, login attempt limiting

### Instructor
- **Permissions**: Manage assigned courses, create assignments, grade submissions, mark attendance
- **Access Level**: Restricted to assigned courses and enrolled students only
- **Registration**: Public registration available with instructor verification
- **Security Controls**: Multi-factor authentication required, access logging, audit trails
- **Test Credentials**: Username: Instructor, Password: Ali@12345

### Manager
- **Permissions**: Full system access, manage courses, users, settings, and security configurations
- **Access Level**: System-wide access to all modules with comprehensive audit logging
- **Registration**: Created via Django admin panel with security approval
- **Security Controls**: Mandatory multi-factor authentication, IP restrictions, session management

## 🔗 API Endpoints with Security Controls

### Authentication
- `GET/POST /login/` - Secure user login with rate limiting
- `GET/POST /student/register/` - Student registration with input validation
- `GET/POST /Instructor/register/` - Instructor registration with verification
- `GET /logout/` - Secure logout with session invalidation

### Student Routes
- `GET /student/dashboard/` - Authenticated student dashboard
- `GET /student/courses/` - View enrolled courses with ownership verification
- `GET /student/assignments/` - View assignments with access controls
- `POST /student/enroll/<course_id>/` - Secure enrollment with payment verification
- `POST /student/submit/<assignment_id>/` - Secure submission with validation
- `GET/POST /student/feedback/` - Feedback with CSRF protection
- `GET /student/progress/` - Progress tracking with data encryption

### Instructor Routes
- `GET /Instructor/dashboard/` - Authenticated instructor dashboard
- `GET /Instructor/students/` - View students with course-level authorization
- `GET/POST /Instructor/assignment/create/` - Assignment creation with validation
- `GET /Instructor/assignments/` - Assignment management with ownership checks
- `POST /Instructor/grade/<submission_id>/` - Secure grading with audit trail
- `GET/POST /Instructor/attendance/` - Attendance marking with verification
- `POST /Instructor/progress/<enrollment_id>/` - Progress updates with logging

### Manager Routes
- `GET /manager/dashboard/` - Secure manager dashboard with analytics
- `GET/POST /manager/course/add/` - Course creation with authorization
- `GET /manager/courses/` - Course management with full access controls
- `POST /manager/allot-Instructor/<course_id>/` - Instructor assignment with separation of duties
- `GET /manager/feedbacks/` - View feedback with data protection
- `GET /manager/progress/` - Progress analysis with aggregated data
- `GET /manager/payments/` - Payment records with encryption
- `POST /manager/payment/update/<payment_id>/` - Payment updates with verification

## 🗄️ Database Models with Security Considerations

### User
- Custom user model with role-based authentication
- Fields: username, email, user_type, phone, address
- Security: Passwords hashed with bcrypt, email as alternative key, account lockout tracking

### Course
- Fields: name, description, duration, difficulty_level, fee, instructor, is_active
- Security: Foreign key integrity, fee encryption, access logging for modifications

### Enrollment
- Links students to courses with payment verification
- Fields: student, course, status, progress_percentage, enrollment_date
- Security: Composite primary keys preventing duplicates, status encryption

### Payment
- Tracks course payments with financial data protection
- Fields: enrollment, amount, payment_method, transaction_id, status
- Security: Amount encryption, transaction logging, PCI compliance considerations

### Assignment
- Course assignments with instructor ownership
- Fields: course, title, description, due_date, max_marks, created_by
- Security: Ownership verification, input sanitization

### Submission
- Student assignment submissions with grading
- Fields: assignment, student, submission_file, marks_obtained, feedback
- Security: File validation, marks encryption, feedback sanitization

### Feedback
- Course reviews with rating system
- Fields: student, course, rating, comment
- Security: Comment sanitization, rating validation

### Attendance
- Student attendance records
- Fields: enrollment, date, status, marked_by
- Security: Marked by verification, tamper-evident logging

## 🛡️ Security Measures Implemented

### Authentication and Authorization
- Multi-factor authentication for instructors and administrators
- Role-based access control with least privilege enforcement
- Account lockout after multiple failed login attempts
- Secure password storage using bcrypt hashing

### Data Protection
- AES encryption for sensitive stored data
- SHA-256 hashing for password verification
- HTTPS enforcement for all communications
- Secure session management with timeout enforcement
- Comprehensive audit logging for sensitive operations

### Input Validation and Output Encoding
- Parameterized queries preventing SQL injection
- Output encoding preventing cross-site scripting
- CSRF tokens on all forms
- File upload validation with type and size restrictions
- Input sanitization for all user-supplied data

### Secure Development Practices
- Security requirements incorporated from initial design
- Threat modeling using misuse cases
- Secure coding standards following PEP 8
- Regular dependency updates for vulnerability patches
- Environment-specific security configurations

## 🧪 Testing

```bash
# Run all tests including security test cases
python manage.py test

# Run specific app tests with security focus
python manage.py test Secure_E_Learning_app.tests.test_security
python manage.py test Secure_E_Learning_app.tests.test_authentication
python manage.py test Secure_E_Learning_app.tests.test_authorization

# Run with coverage reporting
pip install coverage
coverage run --source='.' manage.py test
coverage report

# Security-specific test scenarios
python manage.py test Secure_E_Learning_app.tests.test_input_validation
python manage.py test Secure_E_Learning_app.tests.test_session_management
```

### Black Box Testing Conducted
- Authentication bypass attempts
- SQL injection payload testing
- Cross-site scripting vulnerability scanning
- Privilege escalation attempts
- Session hijacking simulations
- Payment fraud scenarios
- Unauthorized access attempts to protected resources

### Coding Standards for Security
- Follow PEP 8 with security-focused extensions
- Use meaningful variable names preventing information disclosure
- Add comprehensive docstrings documenting security considerations
- Write unit tests for security features and vulnerability prevention
- Update documentation with security configurations and threat models

## 🐛 Known Issues and Mitigations

- File upload size limited to 5MB configurable in settings to prevent denial of service
- Email notifications pending implementation with secure SMTP configuration required
- Certificate generation pending with digital signature security considerations
- Mobile app integration pending with API security requirements
- Payment gateway integration pending with PCI compliance requirements
