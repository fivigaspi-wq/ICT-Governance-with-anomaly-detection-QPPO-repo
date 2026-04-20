from django import forms

from .models import User


class UserCreateForm(forms.ModelForm):
    password = forms.CharField(
        label="Password",
        widget=forms.PasswordInput,
        help_text="Default password can be changed by the user later.",
    )

    class Meta:
        model = User
        fields = [
            "username",
            "first_name",
            "last_name",
            "email",
            "division_office",
            "section",
            "viber_number",
            "role",
        ]

    def save(self, commit: bool = True) -> User:
        user: User = super().save(commit=False)
        password = self.cleaned_data.get("password") or "user123"
        user.set_password(password)
        if commit:
            user.save()
        return user


class UserUpdateForm(forms.ModelForm):
    reset_password = forms.BooleanField(
        required=False,
        initial=False,
        help_text="Tick to reset password to a default value.",
    )

    class Meta:
        model = User
        fields = [
            "first_name",
            "last_name",
            "email",
            "division_office",
            "section",
            "viber_number",
            "role",
            "is_active",
        ]

    def save(self, commit: bool = True) -> User:
        user: User = super().save(commit=False)
        if self.cleaned_data.get("reset_password"):
            user.set_password("user123")
        if commit:
            user.save()
        return user

