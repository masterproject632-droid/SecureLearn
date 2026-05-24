"""
Black Box Test Suite — Phase 3
Secure E-Learning Platform

Covers:
  • UC-S1  : User Registration (related use case)
  • UC-S4  : Payment for Course Fees (related use case)
  • MUC-02 : Input Validation and Sanitization (mitigating use case)
  • MUC-11 : Role-Based Access Control Enforcement (mitigating use case)
  • MUC-08 : Comprehensive Audit Logging (supporting feature)
"""

from decimal import Decimal
from django.test import TestCase, Client
from django.urls import reverse
from .models import User, Course, Enrollment, Payment, AuditLog


# ============================================================
#  H E L P E R S
# ============================================================

def make_student(username='student1', password='SecurePass123!'):
    return User.objects.create_user(
        username=username, password=password,
        email=f'{username}@test.com', user_type='student'
    )


def make_trainer(username='trainer1', password='SecurePass123!'):
    return User.objects.create_user(
        username=username, password=password,
        email=f'{username}@test.com', user_type='trainer'
    )


def make_manager(username='manager1', password='SecurePass123!'):
    return User.objects.create_user(
        username=username, password=password,
        email=f'{username}@test.com', user_type='manager'
    )


def make_course(trainer=None, fee=Decimal('99.99')):
    return Course.objects.create(
        name='Python Security',
        description='Learn secure coding in Python.',
        duration_weeks=6,
        difficulty_level='beginner',
        fee=fee,
        trainer=trainer,
        is_active=True,
    )


# ============================================================
#  T C - 1 x   :   UC-S1  User Registration
# ============================================================

class UserRegistrationTests(TestCase):
    """Black box tests for the Student Registration use case (UC-S1)."""

    def setUp(self):
        self.client = Client()
        self.url = reverse('student_register')

    def _post(self, **overrides):
        data = {
            'username': 'newstudent',
            'first_name': 'Alice',
            'last_name': 'Smith',
            'email': 'alice@test.com',
            'phone': '+966501234567',
            'address': 'Dhahran, Saudi Arabia',
            'password1': 'SecurePass123!',
            'password2': 'SecurePass123!',
        }
        data.update(overrides)
        return self.client.post(self.url, data)

    # TC-1.1 — Valid registration should redirect to student dashboard
    def test_TC_1_1_valid_registration_redirects(self):
        response = self._post()
        self.assertRedirects(response, reverse('student_dashboard'))

    # TC-1.2 — Registered user should have user_type='student'
    def test_TC_1_2_new_user_is_student(self):
        self._post()
        user = User.objects.get(username='newstudent')
        self.assertEqual(user.user_type, 'student')

    # TC-1.3 — Duplicate username should fail
    def test_TC_1_3_duplicate_username_rejected(self):
        make_student(username='newstudent')
        response = self._post()
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='newstudent').count() > 1)

    # TC-1.4 — Duplicate email should fail (MUC-02)
    def test_TC_1_4_duplicate_email_rejected(self):
        User.objects.create_user(
            username='other', password='Pass123!',
            email='alice@test.com', user_type='student'
        )
        response = self._post()
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='newstudent').exists())

    # TC-1.5 — Passwords that do not match should fail
    def test_TC_1_5_password_mismatch_rejected(self):
        response = self._post(password2='DifferentPass456!')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='newstudent').exists())

    # TC-1.6 — XSS payload in username should be rejected (MUC-02)
    def test_TC_1_6_xss_in_username_rejected(self):
        response = self._post(username='<script>alert(1)</script>')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='<script>alert(1)</script>').exists())

    # TC-1.7 — XSS payload in first name should be rejected (MUC-02)
    def test_TC_1_7_xss_in_first_name_rejected(self):
        response = self._post(first_name='<script>alert(1)</script>')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='newstudent').exists())

    # TC-1.8 — Invalid phone format should fail (MUC-02)
    def test_TC_1_8_invalid_phone_rejected(self):
        response = self._post(phone='NOT_A_PHONE!!!')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='newstudent').exists())

    # TC-1.9 — Special chars in username (non-alphanumeric) should fail (MUC-02)
    def test_TC_1_9_special_chars_username_rejected(self):
        response = self._post(username='user; DROP TABLE users--')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='user; DROP TABLE users--').exists())

    # TC-1.10 — Registration creates an audit log entry (MUC-08)
    def test_TC_1_10_registration_creates_audit_log(self):
        self._post()
        self.assertTrue(AuditLog.objects.filter(action='register').exists())


# ============================================================
#  T C - 2 x   :   MUC-11  Role-Based Access Control
# ============================================================

class RoleBasedAccessControlTests(TestCase):
    """Black box tests for RBAC enforcement (MUC-11)."""

    def setUp(self):
        self.client = Client()
        self.student = make_student()
        self.trainer = make_trainer()
        self.manager = make_manager()

    # TC-2.1 — Unauthenticated user redirected to login for student page
    def test_TC_2_1_unauthenticated_redirected_to_login(self):
        response = self.client.get(reverse('student_dashboard'))
        self.assertRedirects(response, '/login/?next=/student/dashboard/')

    # TC-2.2 — Student cannot access trainer dashboard
    def test_TC_2_2_student_denied_trainer_dashboard(self):
        self.client.force_login(self.student)
        response = self.client.get(reverse('trainer_dashboard'))
        self.assertRedirects(response, reverse('home'))

    # TC-2.3 — Trainer cannot access student dashboard
    def test_TC_2_3_trainer_denied_student_dashboard(self):
        self.client.force_login(self.trainer)
        response = self.client.get(reverse('student_dashboard'))
        self.assertRedirects(response, reverse('home'))

    # TC-2.4 — Student cannot access manager dashboard
    def test_TC_2_4_student_denied_manager_dashboard(self):
        self.client.force_login(self.student)
        response = self.client.get(reverse('manager_dashboard'))
        self.assertRedirects(response, reverse('home'))

    # TC-2.5 — Trainer cannot access manager dashboard
    def test_TC_2_5_trainer_denied_manager_dashboard(self):
        self.client.force_login(self.trainer)
        response = self.client.get(reverse('manager_dashboard'))
        self.assertRedirects(response, reverse('home'))

    # TC-2.6 — Student can access student dashboard
    def test_TC_2_6_student_can_access_student_dashboard(self):
        self.client.force_login(self.student)
        response = self.client.get(reverse('student_dashboard'))
        self.assertEqual(response.status_code, 200)

    # TC-2.7 — Trainer can access trainer dashboard
    def test_TC_2_7_trainer_can_access_trainer_dashboard(self):
        self.client.force_login(self.trainer)
        response = self.client.get(reverse('trainer_dashboard'))
        self.assertEqual(response.status_code, 200)

    # TC-2.8 — Manager can access manager dashboard
    def test_TC_2_8_manager_can_access_manager_dashboard(self):
        self.client.force_login(self.manager)
        response = self.client.get(reverse('manager_dashboard'))
        self.assertEqual(response.status_code, 200)

    # TC-2.9 — RBAC violation generates an audit log entry (MUC-08)
    def test_TC_2_9_rbac_violation_logged(self):
        self.client.force_login(self.student)
        self.client.get(reverse('trainer_dashboard'))
        self.assertTrue(AuditLog.objects.filter(action='access_denied').exists())

    # TC-2.10 — Student cannot access another student's payment page
    def test_TC_2_10_student_cannot_access_other_student_payment(self):
        other_student = make_student(username='other_student')
        course = make_course()
        enrollment = Enrollment.objects.create(
            student=other_student, course=course, status='pending'
        )
        self.client.force_login(self.student)
        response = self.client.get(
            reverse('student_make_payment', kwargs={'enrollment_id': enrollment.id})
        )
        self.assertEqual(response.status_code, 404)


# ============================================================
#  T C - 3 x   :   UC-S4  Payment & MUC-02 Price Enforcement
# ============================================================

class PaymentTests(TestCase):
    """Black box tests for payment processing (UC-S4) and price manipulation prevention (MUC-02)."""

    def setUp(self):
        self.client = Client()
        self.student = make_student()
        self.course = make_course(fee=Decimal('150.00'))
        self.enrollment = Enrollment.objects.create(
            student=self.student, course=self.course, status='pending'
        )
        self.client.force_login(self.student)
        self.url = reverse('student_make_payment', kwargs={'enrollment_id': self.enrollment.id})

    def _post_payment(self, amount=None, method='credit_card'):
        return self.client.post(self.url, {
            'amount': amount or self.course.fee,
            'payment_method': method,
            'transaction_id': 'TXN-TEST-001',
            'notes': '',
        })

    # TC-3.1 — Valid payment activates enrollment
    def test_TC_3_1_valid_payment_activates_enrollment(self):
        self._post_payment()
        self.enrollment.refresh_from_db()
        self.assertEqual(self.enrollment.status, 'active')

    # TC-3.2 — Valid payment creates a Payment record
    def test_TC_3_2_valid_payment_creates_record(self):
        self._post_payment()
        self.assertEqual(Payment.objects.filter(enrollment=self.enrollment).count(), 1)

    # TC-3.3 — Server enforces correct fee regardless of submitted amount (MUC-02 / MC-09)
    def test_TC_3_3_price_manipulation_prevented(self):
        """Submitting a manipulated lower price must not affect what is stored."""
        self._post_payment(amount=Decimal('0.01'))
        payment = Payment.objects.get(enrollment=self.enrollment)
        self.assertEqual(payment.amount, Decimal('150.00'))

    # TC-3.4 — Manipulated higher price is also ignored
    def test_TC_3_4_inflated_price_ignored(self):
        self._post_payment(amount=Decimal('99999.99'))
        payment = Payment.objects.get(enrollment=self.enrollment)
        self.assertEqual(payment.amount, Decimal('150.00'))

    # TC-3.5 — Successful payment is recorded in audit log (MUC-08)
    def test_TC_3_5_payment_creates_audit_log(self):
        self._post_payment()
        self.assertTrue(AuditLog.objects.filter(action='payment').exists())

    # TC-3.6 — Payment page requires authentication
    def test_TC_3_6_payment_requires_authentication(self):
        self.client.logout()
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 302)

    # TC-3.7 — Script injection in transaction ID is rejected (MUC-02)
    def test_TC_3_7_script_in_transaction_id_rejected(self):
        response = self.client.post(self.url, {
            'amount': self.course.fee,
            'payment_method': 'credit_card',
            'transaction_id': '<script>alert(1)</script>',
            'notes': '',
        })
        self.assertEqual(response.status_code, 200)
        self.assertFalse(Payment.objects.filter(enrollment=self.enrollment).exists())


# ============================================================
#  T C - 4 x   :   MUC-02  Input Validation — Form Level
# ============================================================

class InputValidationTests(TestCase):
    """Black box tests verifying MUC-02 input validation across forms."""

    def setUp(self):
        self.client = Client()
        self.url = reverse('student_register')

    def _post(self, **overrides):
        data = {
            'username': 'validuser',
            'first_name': 'Valid',
            'last_name': 'User',
            'email': 'valid@test.com',
            'phone': '+15005550006',
            'address': 'Test Address',
            'password1': 'SecurePass123!',
            'password2': 'SecurePass123!',
        }
        data.update(overrides)
        return self.client.post(self.url, data)

    # TC-4.1 — javascript: URI in address is rejected
    def test_TC_4_1_javascript_uri_in_address_rejected(self):
        response = self._post(address='javascript:alert(document.cookie)')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='validuser').exists())

    # TC-4.2 — iframe tag in address is rejected
    def test_TC_4_2_iframe_in_address_rejected(self):
        response = self._post(address='<iframe src="http://evil.com"></iframe>')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='validuser').exists())

    # TC-4.3 — Numbers in first name are rejected
    def test_TC_4_3_numbers_in_first_name_rejected(self):
        response = self._post(first_name='Al1ce')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='validuser').exists())

    # TC-4.4 — SQL injection string in username is rejected
    def test_TC_4_4_sql_injection_username_rejected(self):
        response = self._post(username="admin'--")
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username="admin'--").exists())

    # TC-4.5 — Clean data with valid inputs passes all validation
    def test_TC_4_5_clean_valid_data_passes(self):
        response = self._post()
        self.assertRedirects(response, reverse('student_dashboard'))


# ============================================================
#  T C - 5 x   :   MUC-08  Audit Logging
# ============================================================

class AuditLoggingTests(TestCase):
    """Black box tests verifying audit log creation (MUC-08)."""

    def setUp(self):
        self.client = Client()
        self.student = make_student()

    # TC-5.1 — Successful login creates audit log
    def test_TC_5_1_login_creates_audit_log(self):
        self.client.post(reverse('login'), {
            'username': 'student1',
            'password': 'SecurePass123!',
        })
        self.assertTrue(AuditLog.objects.filter(action='login').exists())

    # TC-5.2 — Logout creates audit log
    def test_TC_5_2_logout_creates_audit_log(self):
        self.client.force_login(self.student)
        self.client.get(reverse('logout'))
        self.assertTrue(AuditLog.objects.filter(action='logout').exists())

    # TC-5.3 — Enrollment creates audit log
    def test_TC_5_3_enrollment_creates_audit_log(self):
        course = make_course()
        self.client.force_login(self.student)
        self.client.get(reverse('student_enroll_course', kwargs={'course_id': course.id}))
        self.assertTrue(AuditLog.objects.filter(action='enroll').exists())
