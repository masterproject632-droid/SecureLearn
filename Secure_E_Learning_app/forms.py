import re
from django import forms
from django.contrib.auth.forms import UserCreationForm, AuthenticationForm
from django.core.validators import RegexValidator
from django.core.exceptions import ValidationError
from .models import User, Course, Enrollment, Payment, Assignment, Submission, Feedback, Attendance


# ============= INPUT VALIDATION UTILITIES (MUC-02) =============

phone_validator = RegexValidator(
    regex=r'^\+?1?\d{9,15}$',
    message="Phone number must be entered in the format: '+999999999'. Up to 15 digits allowed."
)

DANGEROUS_PATTERNS = [
    '<script', '</script>', 'javascript:', 'onload=', 'onerror=',
    'onclick=', '<iframe', 'eval(', 'document.cookie', 'alert(',
    'onmouseover=', 'onfocus=', 'expression(',
]


def validate_no_scripts(value):
    """Prevent XSS by rejecting inputs containing dangerous HTML/JS patterns (MUC-02)."""
    if value:
        value_lower = value.lower()
        for pattern in DANGEROUS_PATTERNS:
            if pattern in value_lower:
                raise ValidationError(
                    "Input contains potentially dangerous content. Please remove any HTML or script tags."
                )
    return value


def validate_username_chars(value):
    """Enforce alphanumeric-only usernames to prevent injection via username fields (MUC-02)."""
    if not re.match(r'^[a-zA-Z0-9_]+$', value):
        raise ValidationError(
            "Username may only contain letters, numbers, and underscores."
        )
    return value


def validate_name_chars(value):
    """Allow only letters, spaces, hyphens and apostrophes in name fields (MUC-02)."""
    if value and not re.match(r"^[a-zA-Z\s\-']+$", value):
        raise ValidationError(
            "Name may only contain letters, spaces, hyphens, and apostrophes."
        )
    return value


# ============= REGISTRATION FORMS =============

class StudentRegistrationForm(UserCreationForm):
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={'class': 'form-control', 'placeholder': 'Enter email address'})
    )
    phone = forms.CharField(
        max_length=15,
        required=False,
        widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': '+1234567890'}),
        validators=[phone_validator]
    )
    address = forms.CharField(
        widget=forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        required=False
    )

    class Meta:
        model = User
        fields = ['username', 'first_name', 'last_name', 'email', 'phone', 'address', 'password1', 'password2']
        widgets = {
            'username': forms.TextInput(attrs={'class': 'form-control'}),
            'first_name': forms.TextInput(attrs={'class': 'form-control'}),
            'last_name': forms.TextInput(attrs={'class': 'form-control'}),
        }

    def clean_username(self):
        username = self.cleaned_data.get('username', '')
        return validate_username_chars(username)

    def clean_first_name(self):
        value = self.cleaned_data.get('first_name', '')
        validate_no_scripts(value)
        return validate_name_chars(value)

    def clean_last_name(self):
        value = self.cleaned_data.get('last_name', '')
        validate_no_scripts(value)
        return validate_name_chars(value)

    def clean_address(self):
        return validate_no_scripts(self.cleaned_data.get('address', ''))

    def clean_email(self):
        email = self.cleaned_data.get('email', '').lower().strip()
        if User.objects.filter(email__iexact=email).exists():
            raise ValidationError("An account with this email address already exists.")
        return email

    def save(self, commit=True):
        user = super().save(commit=False)
        user.user_type = 'student'
        if commit:
            user.save()
        return user


class TrainerRegistrationForm(UserCreationForm):
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={'class': 'form-control'})
    )
    phone = forms.CharField(
        max_length=15,
        required=False,
        widget=forms.TextInput(attrs={'class': 'form-control'}),
        validators=[phone_validator]
    )
    address = forms.CharField(
        widget=forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        required=False
    )

    class Meta:
        model = User
        fields = ['username', 'first_name', 'last_name', 'email', 'phone', 'address', 'password1', 'password2']
        widgets = {
            'username': forms.TextInput(attrs={'class': 'form-control'}),
            'first_name': forms.TextInput(attrs={'class': 'form-control'}),
            'last_name': forms.TextInput(attrs={'class': 'form-control'}),
        }

    def clean_username(self):
        username = self.cleaned_data.get('username', '')
        return validate_username_chars(username)

    def clean_first_name(self):
        value = self.cleaned_data.get('first_name', '')
        validate_no_scripts(value)
        return validate_name_chars(value)

    def clean_last_name(self):
        value = self.cleaned_data.get('last_name', '')
        validate_no_scripts(value)
        return validate_name_chars(value)

    def clean_address(self):
        return validate_no_scripts(self.cleaned_data.get('address', ''))

    def clean_email(self):
        email = self.cleaned_data.get('email', '').lower().strip()
        if User.objects.filter(email__iexact=email).exists():
            raise ValidationError("An account with this email address already exists.")
        return email

    def save(self, commit=True):
        user = super().save(commit=False)
        user.user_type = 'trainer'
        if commit:
            user.save()
        return user


class CustomLoginForm(AuthenticationForm):
    username = forms.CharField(
        widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Username'})
    )
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control', 'placeholder': 'Password'})
    )


# ============= COURSE AND ENROLLMENT FORMS =============

class CourseForm(forms.ModelForm):
    class Meta:
        model = Course
        fields = ['name', 'description', 'duration_weeks', 'difficulty_level', 'fee', 'trainer', 'is_active']
        widgets = {
            'name': forms.TextInput(attrs={'class': 'form-control'}),
            'description': forms.Textarea(attrs={'class': 'form-control', 'rows': 4}),
            'duration_weeks': forms.NumberInput(attrs={'class': 'form-control'}),
            'difficulty_level': forms.Select(attrs={'class': 'form-control'}),
            'fee': forms.NumberInput(attrs={'class': 'form-control', 'step': '0.01'}),
            'trainer': forms.Select(attrs={'class': 'form-control'}),
            'is_active': forms.CheckboxInput(attrs={'class': 'form-check-input'}),
        }

    def clean_name(self):
        return validate_no_scripts(self.cleaned_data.get('name', ''))

    def clean_description(self):
        return validate_no_scripts(self.cleaned_data.get('description', ''))


class EnrollmentForm(forms.ModelForm):
    class Meta:
        model = Enrollment
        fields = ['course']
        widgets = {
            'course': forms.Select(attrs={'class': 'form-control'}),
        }


class PaymentForm(forms.ModelForm):
    """
    Payment form — the amount field is display-only for UX purposes.
    Server-side views always override the amount with the authoritative course fee
    to prevent price manipulation attacks (MC-09 / MUC-02).
    """
    class Meta:
        model = Payment
        fields = ['amount', 'payment_method', 'transaction_id', 'notes']
        widgets = {
            'amount': forms.NumberInput(attrs={
                'class': 'form-control',
                'step': '0.01',
                'readonly': 'readonly',
                'title': 'Amount is set by the system and cannot be modified.',
            }),
            'payment_method': forms.Select(attrs={'class': 'form-control'}),
            'transaction_id': forms.TextInput(attrs={'class': 'form-control'}),
            'notes': forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        }

    def clean_transaction_id(self):
        tid = self.cleaned_data.get('transaction_id', '')
        if tid and not re.match(r'^[a-zA-Z0-9_\-]+$', tid):
            raise ValidationError(
                "Transaction ID may only contain letters, numbers, hyphens, and underscores."
            )
        return tid

    def clean_notes(self):
        return validate_no_scripts(self.cleaned_data.get('notes', ''))


# ============= ASSIGNMENT AND SUBMISSION FORMS =============

class AssignmentForm(forms.ModelForm):
    class Meta:
        model = Assignment
        fields = ['course', 'title', 'description', 'due_date', 'max_marks']
        widgets = {
            'course': forms.Select(attrs={'class': 'form-control'}),
            'title': forms.TextInput(attrs={'class': 'form-control'}),
            'description': forms.Textarea(attrs={'class': 'form-control', 'rows': 4}),
            'due_date': forms.DateTimeInput(attrs={'class': 'form-control', 'type': 'datetime-local'}),
            'max_marks': forms.NumberInput(attrs={'class': 'form-control'}),
        }

    def clean_title(self):
        return validate_no_scripts(self.cleaned_data.get('title', ''))

    def clean_description(self):
        return validate_no_scripts(self.cleaned_data.get('description', ''))


class SubmissionForm(forms.ModelForm):
    ALLOWED_EXTENSIONS = ['.pdf', '.doc', '.docx', '.txt', '.zip', '.py', '.java', '.cpp', '.png', '.jpg']

    class Meta:
        model = Submission
        fields = ['submission_file', 'submission_text']
        widgets = {
            'submission_file': forms.FileInput(attrs={'class': 'form-control'}),
            'submission_text': forms.Textarea(attrs={'class': 'form-control', 'rows': 4}),
        }

    def clean_submission_file(self):
        f = self.cleaned_data.get('submission_file')
        if f:
            ext = '.' + f.name.rsplit('.', 1)[-1].lower() if '.' in f.name else ''
            if ext not in self.ALLOWED_EXTENSIONS:
                raise ValidationError(
                    f"File type '{ext}' is not permitted. Allowed types: {', '.join(self.ALLOWED_EXTENSIONS)}"
                )
            if f.size > 10 * 1024 * 1024:  # 10 MB limit
                raise ValidationError("File size must not exceed 10 MB.")
        return f

    def clean_submission_text(self):
        return validate_no_scripts(self.cleaned_data.get('submission_text', ''))


class GradeSubmissionForm(forms.ModelForm):
    class Meta:
        model = Submission
        fields = ['marks_obtained', 'feedback']
        widgets = {
            'marks_obtained': forms.NumberInput(attrs={'class': 'form-control'}),
            'feedback': forms.Textarea(attrs={'class': 'form-control', 'rows': 4}),
        }

    def clean_feedback(self):
        return validate_no_scripts(self.cleaned_data.get('feedback', ''))


class FeedbackForm(forms.ModelForm):
    class Meta:
        model = Feedback
        fields = ['course', 'rating', 'comment']
        widgets = {
            'course': forms.Select(attrs={'class': 'form-control'}),
            'rating': forms.Select(attrs={'class': 'form-control'}),
            'comment': forms.Textarea(attrs={'class': 'form-control', 'rows': 4}),
        }

    def clean_comment(self):
        return validate_no_scripts(self.cleaned_data.get('comment', ''))


class AttendanceForm(forms.ModelForm):
    class Meta:
        model = Attendance
        fields = ['enrollment', 'date', 'status', 'notes']
        widgets = {
            'enrollment': forms.Select(attrs={'class': 'form-control'}),
            'date': forms.DateInput(attrs={'class': 'form-control', 'type': 'date'}),
            'status': forms.Select(attrs={'class': 'form-control'}),
            'notes': forms.Textarea(attrs={'class': 'form-control', 'rows': 2}),
        }

    def clean_notes(self):
        return validate_no_scripts(self.cleaned_data.get('notes', ''))


class UpdatePaymentForm(forms.ModelForm):
    class Meta:
        model = Payment
        fields = ['amount', 'payment_method', 'status', 'transaction_id', 'notes']
        widgets = {
            'amount': forms.NumberInput(attrs={'class': 'form-control', 'step': '0.01'}),
            'payment_method': forms.Select(attrs={'class': 'form-control'}),
            'status': forms.Select(attrs={'class': 'form-control'}),
            'transaction_id': forms.TextInput(attrs={'class': 'form-control'}),
            'notes': forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        }

    def clean_transaction_id(self):
        tid = self.cleaned_data.get('transaction_id', '')
        if tid and not re.match(r'^[a-zA-Z0-9_\-]+$', tid):
            raise ValidationError(
                "Transaction ID may only contain letters, numbers, hyphens, and underscores."
            )
        return tid

    def clean_notes(self):
        return validate_no_scripts(self.cleaned_data.get('notes', ''))


class TrainerAllotmentForm(forms.ModelForm):
    class Meta:
        model = Course
        fields = ['trainer']
        widgets = {
            'trainer': forms.Select(attrs={'class': 'form-control'}),
        }
