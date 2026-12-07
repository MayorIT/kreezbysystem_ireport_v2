(function () {
    'use strict';

    var form = document.getElementById('local-login-form');
    var errorMessage = document.getElementById('login-error');
    var usernameInput = document.getElementById('username');
    var passwordInput = document.getElementById('password');
    var passwordToggle = document.getElementById('toggle-password');
    var helpToggle = document.getElementById('forgot-toggle');
    var helpNote = document.getElementById('forgot-note');
    var DEMO_PASSWORD = 'kreezby123';
    var ACCEPTED_USERNAMES = ['it', 'itkreezby', 'marcelaadmin', 'brentadmin'];
    var USER_LABELS = { it: 'IT Kreezby', itkreezby: 'IT Kreezby', marcelaadmin: 'Marcela (Head Admin)', brentadmin: 'Brent (Admin)' };

    function showError(message) {
        errorMessage.textContent = message;
        errorMessage.hidden = false;
    }

    try {
        var existing = JSON.parse(localStorage.getItem('kreezby_session') || 'null');
        if (existing && existing.accountType === 'IT Support') {
            window.location.replace('index.html');
            return;
        }
    } catch (error) {
        showError('Browser storage is unavailable. Enable local storage to use this portal.');
    }

    passwordToggle.addEventListener('click', function () {
        var showing = passwordInput.type === 'password';
        passwordInput.type = showing ? 'text' : 'password';
        passwordToggle.setAttribute('aria-label', showing ? 'Hide password' : 'Show password');
    });

    helpToggle.addEventListener('click', function () {
        var expanded = helpToggle.getAttribute('aria-expanded') === 'true';
        helpToggle.setAttribute('aria-expanded', expanded ? 'false' : 'true');
        helpNote.hidden = expanded;
    });

    form.addEventListener('submit', function (event) {
        event.preventDefault();
        errorMessage.hidden = true;

        var username = String(usernameInput.value || '').trim().toLowerCase().replace(/[\s._-]+/g, '');
        var password = String(passwordInput.value || '');
        if (ACCEPTED_USERNAMES.indexOf(username) === -1 || password !== DEMO_PASSWORD) {
            showError('That username or password is not correct.');
            passwordInput.focus();
            return;
        }

        try {
            localStorage.setItem('kreezby_session', JSON.stringify({
                identity: username,
                userName: USER_LABELS[username] || 'IT Kreezby',
                accountType: 'IT Support',
                remember: true,
                localOnly: true
            }));
        } catch (error) {
            showError('Could not save your local sign-in. Check browser storage settings and try again.');
            return;
        }

        window.location.replace('index.html');
    });
})();
