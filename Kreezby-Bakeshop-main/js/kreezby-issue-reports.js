/**
 * Shared issue-report store for every portal.
 * User forms write here; IT students read them in it_kreezby/index.html.
 */
(function (root) {
    'use strict';

    var STORAGE_KEY = 'kreezby-issue-reports-v1';
    var CUSTOMER_LEGACY_KEY = 'kreezbyCustomerIssueReports';
    var MAX_IMAGE_SOURCE_BYTES = 12 * 1024 * 1024;
    var MAX_IMAGE_BLOB_BYTES = 650 * 1024;
    var MAX_IMAGE_DATA_URL_LENGTH = 900000;
    var CYBER_EXERCISE_SEED_KEY = 'kreezby-cyber-exercise-reports-v3';
    var OLD_EXERCISE_IDS = ['EXERCISE-MALWARE-001', 'EXERCISE-SQLI-001', 'EXERCISE-ACCESS-001', 'EXERCISE-LEAK-001', 'EXERCISE-DDOS-001'];
    var SECURITY_INCIDENT_TYPES = [
        'Malware Infection',
        'SQL Injection Attack',
        'Unauthorized Access',
        'Data Leakage',
        'DDoS Attack'
    ];
    var CYBER_EXERCISE_REPORTS = [
        {
            id: 'KZ-IR-2026-001',
            incidentTitle: 'Unauthorized access via password spraying',
            issueType: 'Unauthorized Access',
            priority: 'High',
            status: 'In Progress',
            role: 'IT Support',
            submittedBy: 'April Angeline M. Cantos (IT Lead)',
            reference: 'Login API (/api/login)',
            isTrainingExercise: false,
            affectedSystem: 'Kreezby login API and staff portal',
            affectedUsers: '1',
            detectionMethod: 'Spike of failed-login entries in security_log',
            detectedAt: '2026-12-07T22:16:00',
            submittedAt: '2026-12-07T22:55:00',
            description: 'A username-enumeration and password-spray attack signed in to a staff account that was still on the starter password. The attacker rotated the X-Forwarded-For header on each request to bypass the 5-attempt lockout, confirmed valid usernames from the different login error messages, then read customer orders through the staff session. Captured during an authorized assessment on the project test copy.',
            impact: 'A staff account could view sales, stock and customer orders during the session. No records were changed or deleted. Logins slowed about 1 second during the spray.',
            responseActions: 'Deactivated the compromised staff account; signed out all staff and admin sessions; blocked the attacker IP; exported security_log as evidence; removed the starter password from the remaining accounts that still used it.',
            rootCause: 'The lockout counts failures per client IP read from the attacker-controlled X-Forwarded-For header; accounts accept the shared starter password; login error messages reveal which usernames are valid; and successful logins are not written to the security log.',
            recoveryActions: 'Re-enable the account with a new 12-character password once the fixes are applied; schedule a re-test with the same attack.',
            evidenceReference: 'incident-evidence/security_log.json; terminal output of scripts/incident-sim-local.js; the /security-log and /portal page screenshots.',
            lessonsLearned: 'Read the client IP only from the trusted platform header; lock per account, not per IP; return one generic login error; log successful logins; and require MFA for admin accounts.'
        }
    ];
    var LEGACY_TRAINING_REPORT_IDS = [
        'SIM-TRAINING-MALWARE',
        'SIM-TRAINING-SQLI',
        'SIM-TRAINING-ACCESS',
        'SIM-TRAINING-LEAK',
        'SIM-TRAINING-DDOS'
    ];

    function clone(value) {
        return JSON.parse(JSON.stringify(value));
    }

    function safeImageData(value) {
        if (typeof value !== 'string' || value.length > MAX_IMAGE_DATA_URL_LENGTH) return '';
        return /^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(value) ? value : '';
    }

    function readRaw() {
        try {
            var parsed = JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]');
            return Array.isArray(parsed) ? parsed : [];
        } catch (e) {
            return [];
        }
    }

    function writeRaw(list) {
        try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify(list));
        } catch (e) {
            throw new Error('The issue report could not be saved in this browser. Check available storage and try again.');
        }
    }

    function removeLegacyTrainingReports() {
        var rows = readRaw();
        var remaining = rows.filter(function (row) {
            return LEGACY_TRAINING_REPORT_IDS.indexOf(row && row.id) === -1;
        });
        var removed = rows.length - remaining.length;
        if (removed) writeRaw(remaining);
        return removed;
    }

    function ensureCyberExerciseReports() {
        var seeded;
        try {
            seeded = localStorage.getItem(CYBER_EXERCISE_SEED_KEY) === '1';
        } catch (error) {
            throw new Error('Cybersecurity exercise reports could not be checked in this browser.');
        }
        if (seeded) return 0;

        var rows = readRaw().filter(function (row) { return OLD_EXERCISE_IDS.indexOf(row && row.id) === -1; });
        var existingIds = {};
        rows.forEach(function (row) { existingIds[row && row.id] = true; });
        var now = Date.now();
        var added = [];
        CYBER_EXERCISE_REPORTS.forEach(function (scenario, index) {
            if (existingIds[scenario.id]) return;
            var timestamp = new Date(now - index * 60000).toISOString();
            added.push(normalize(Object.assign({}, scenario, {
                role: scenario.role || 'Training Exercise',
                submittedBy: scenario.submittedBy || 'Training Exercise',
                reference: scenario.reference || 'Internal training exercise',
                status: scenario.status || 'New',
                isTrainingExercise: scenario.isTrainingExercise !== false,
                detectedAt: scenario.detectedAt || timestamp,
                submittedAt: scenario.submittedAt || timestamp,
                updatedAt: timestamp
            })));
        });
        writeRaw(added.concat(rows));
        try {
            localStorage.setItem(CYBER_EXERCISE_SEED_KEY, '1');
        } catch (error) {
            throw new Error('Cybersecurity exercise reports were saved but could not be marked as loaded.');
        }
        return added.length;
    }

    function formatReceived(iso) {
        var d = iso ? new Date(iso) : new Date();
        if (isNaN(d.getTime())) return String(iso || '');
        return d.toLocaleString('en-PH', {
            year: 'numeric', month: 'short', day: 'numeric',
            hour: 'numeric', minute: '2-digit', hour12: true
        });
    }

    function normalize(entry) {
        if (!entry || typeof entry !== 'object') return null;
        var status = String(entry.status || 'New');
        if (status === 'Closed') status = 'Resolved';
        return {
            id: entry.id || ('ISS-' + Date.now()),
            role: entry.role || 'User',
            submittedBy: entry.submittedBy || entry.fullName || 'Unknown',
            accountId: entry.accountId || '',
            accountName: entry.accountName || '',
            contact: entry.contact || entry.email || '',
            issueType: entry.issueType || 'Other',
            reference: entry.reference || entry.orderNumber || entry.affectedArea || entry.branch || '—',
            description: entry.description || '',
            notes: entry.notes || entry.steps || '',
            attachmentName: entry.attachmentName || '',
            attachmentDataUrl: safeImageData(entry.attachmentDataUrl),
            isTrainingExercise: entry.isTrainingExercise === true,
            priority: entry.priority || entry.severity || 'Normal',
            incidentTitle: entry.incidentTitle || entry.title || '',
            detectedAt: entry.detectedAt || '',
            affectedSystem: entry.affectedSystem || '',
            affectedUsers: entry.affectedUsers == null ? '' : String(entry.affectedUsers),
            detectionMethod: entry.detectionMethod || '',
            impact: entry.impact || '',
            responseActions: entry.responseActions || '',
            rootCause: entry.rootCause || '',
            recoveryActions: entry.recoveryActions || '',
            evidenceReference: entry.evidenceReference || '',
            lessonsLearned: entry.lessonsLearned || '',
            status: status,
            submittedAt: entry.submittedAt || new Date().toISOString(),
            updatedAt: entry.updatedAt || entry.submittedAt || new Date().toISOString()
        };
    }

    function importLegacyCustomerReports(list) {
        var existingIds = {};
        list.forEach(function (item) { existingIds[item.id] = true; });
        try {
            var legacy = JSON.parse(localStorage.getItem(CUSTOMER_LEGACY_KEY) || '[]');
            if (!Array.isArray(legacy)) return list;
            legacy.forEach(function (item) {
                var mapped = normalize({
                    id: item.id,
                    role: 'Customer',
                    submittedBy: item.fullName,
                    contact: item.contact,
                    issueType: item.issueType,
                    reference: item.orderNumber,
                    description: item.description,
                    notes: item.notes,
                    attachmentName: item.attachmentName,
                    status: 'New',
                    submittedAt: item.submittedAt
                });
                if (mapped && !existingIds[mapped.id]) {
                    list.push(mapped);
                    existingIds[mapped.id] = true;
                }
            });
        } catch (e) { /* ignore */ }
        return list;
    }

    function list() {
        var rows = importLegacyCustomerReports(readRaw().map(normalize).filter(Boolean));
        rows.sort(function (a, b) {
            return String(b.submittedAt).localeCompare(String(a.submittedAt));
        });
        return clone(rows);
    }

    // ---- Who is reporting: always the signed-in account, never a typed or made-up name ----
    var ROLE_LABELS = {
        'Head Administrator': 'Head Admin',
        'Administrator': 'Admin',
        'Admin': 'Admin',
        'Staff': 'Staff',
        'Retailer': 'Retailer',
        'Customer': 'Customer',
        'Regular Customer': 'Customer'
    };
    var ROLE_BUCKETS = {
        'Head Administrator': 'admins', 'Administrator': 'admins', 'Admin': 'admins',
        'Staff': 'staff', 'Retailer': 'retailers', 'Customer': 'customers', 'Regular Customer': 'customers'
    };

    function readSession() {
        try {
            var s = JSON.parse(localStorage.getItem('kreezby_session') || '{}');
            return s && typeof s === 'object' ? s : {};
        } catch (e) { return {}; }
    }

    function lower(v) { return String(v == null ? '' : v).trim().toLowerCase(); }

    // The account record of the signed-in user, from the shared account list.
    function findAccount(session) {
        var bucket = ROLE_BUCKETS[session.accountType];
        if (!bucket) return null;
        try {
            var users = JSON.parse(localStorage.getItem('kreezby_maintenance_users') || '{}');
            var rows = users && Array.isArray(users[bucket]) ? users[bucket] : [];
            var keys = [session.accountId, session.customerId, session.identity, session.username, session.email]
                .map(lower).filter(Boolean);
            for (var i = 0; i < rows.length; i++) {
                var row = rows[i] || {};
                var rowKeys = [row.id, row.user_id, row.username, row.email, row.contact]
                    .map(lower).filter(Boolean);
                for (var k = 0; k < rowKeys.length; k++) {
                    if (keys.indexOf(rowKeys[k]) !== -1) return row;
                }
            }
        } catch (e) { /* use the session only */ }
        return null;
    }

    function currentReporter() {
        var session = readSession();
        var name = String(session.userName || '').trim();
        if (!name || !session.accountType) return null;
        var account = findAccount(session) || {};
        return {
            name: name,
            role: ROLE_LABELS[session.accountType] || session.accountType,
            contact: String(session.email || account.email || account.contact || account.phone || session.identity || '').trim(),
            accountId: String(session.accountId || session.customerId || account.id || account.user_id || session.identity || '')
        };
    }

    function prepareAttachment(file) {
        return new Promise(function (resolve, reject) {
            var name = file && file.name ? String(file.name).slice(0, 255) : '';
            if (!file) {
                resolve({ attachmentName: '', attachmentDataUrl: '' });
                return;
            }
            if (!/^image\//i.test(file.type || '')) {
                resolve({ attachmentName: name, attachmentDataUrl: '' });
                return;
            }
            if (!/^image\/(?:jpeg|png|webp|gif|bmp)$/i.test(file.type)) {
                reject(new Error('Choose a JPG, PNG, GIF, or WEBP image for image evidence.'));
                return;
            }
            if (file.size > MAX_IMAGE_SOURCE_BYTES) {
                reject(new Error('The selected image is too large. Choose an image under 12 MB.'));
                return;
            }

            var imageUrl = URL.createObjectURL(file);
            var image = new Image();
            image.onerror = function () {
                URL.revokeObjectURL(imageUrl);
                reject(new Error('The selected image could not be read. Choose another image and try again.'));
            };
            image.onload = function () {
                URL.revokeObjectURL(imageUrl);
                function encode(maxDimension, quality, done) {
                    var scale = Math.min(1, maxDimension / Math.max(image.naturalWidth, image.naturalHeight));
                    var canvas = document.createElement('canvas');
                    canvas.width = Math.max(1, Math.round(image.naturalWidth * scale));
                    canvas.height = Math.max(1, Math.round(image.naturalHeight * scale));
                    var context = canvas.getContext('2d');
                    if (!context) {
                        done(null);
                        return;
                    }
                    context.fillStyle = '#fff';
                    context.fillRect(0, 0, canvas.width, canvas.height);
                    context.drawImage(image, 0, 0, canvas.width, canvas.height);
                    canvas.toBlob(done, 'image/jpeg', quality);
                }
                function readBlob(blob) {
                    if (!blob || blob.size > MAX_IMAGE_BLOB_BYTES) {
                        reject(new Error('The image could not be reduced enough to save. Choose a smaller image and try again.'));
                        return;
                    }
                    var reader = new FileReader();
                    reader.onerror = function () {
                        reject(new Error('The selected image could not be saved. Choose another image and try again.'));
                    };
                    reader.onload = function () {
                        var dataUrl = safeImageData(reader.result);
                        if (!dataUrl) {
                            reject(new Error('The selected image could not be saved. Choose another image and try again.'));
                            return;
                        }
                        resolve({ attachmentName: name, attachmentDataUrl: dataUrl });
                    };
                    reader.readAsDataURL(blob);
                }
                encode(1440, 0.82, function (blob) {
                    if (!blob) {
                        reject(new Error('The selected image could not be processed. Choose another image and try again.'));
                    } else if (blob.size <= MAX_IMAGE_BLOB_BYTES) {
                        readBlob(blob);
                    } else {
                        encode(1024, 0.62, readBlob);
                    }
                });
            };
            image.src = imageUrl;
        });
    }

    // Fill the report form with the signed-in account so the name cannot be changed.
    function fillReportForm() {
        var reporter = currentReporter();
        if (!reporter) return;
        document.querySelectorAll('form.report-form, form#customer-issue-form, form[data-issue-form]').forEach(function (form) {
            var nameInput = form.querySelector('[name="fullName"]');
            var storeInput = form.querySelector('[name="storeName"]');
            var contactInput = form.querySelector('[name="email"]') || form.querySelector('[name="contact"]');
            // Staff type their own name (filled in to start with); the signed-in account is
            // still saved with the report. Other forms keep the account name locked.
            var typesOwnName = form.hasAttribute('data-own-name');
            [nameInput, storeInput].forEach(function (input) {
                if (!input) return;
                if (input === nameInput && typesOwnName) {
                    if (!input.value) input.value = reporter.name;
                    return;
                }
                input.value = reporter.name;
                input.readOnly = true;
                input.title = 'Filled from the account you are signed in with.';
            });
            if (contactInput && reporter.contact) {
                var fitsEmail = contactInput.type !== 'email' || /@/.test(reporter.contact);
                if (fitsEmail && !contactInput.value) contactInput.value = reporter.contact;
            }
        });
    }

    if (root.document) {
        if (root.document.readyState === 'loading') root.document.addEventListener('DOMContentLoaded', fillReportForm);
        else fillReportForm();
    }

    function add(entry) {
        // Whoever is signed in is the reporter, whatever was typed in the form.
        var reporter = currentReporter();
        if (reporter && entry && typeof entry === 'object') {
            // The account that really sent it is always kept; a typed name is shown next to it.
            entry.accountName = reporter.name;
            if (!entry.ownName || !String(entry.submittedBy || '').trim()) entry.submittedBy = reporter.name;
            entry.accountId = reporter.accountId;
            if (!entry.role || entry.role === 'User') entry.role = reporter.role;
            if (reporter.contact) entry.contact = reporter.contact;
        }
        var report = normalize(entry);
        var rows = list();
        rows.unshift(report);
        writeRaw(rows);
        return clone(report);
    }

    function setStatus(id, status) {
        var rows = list();
        var found = null;
        rows.forEach(function (row) {
            if (row.id === id) {
                row.status = status || row.status;
                row.updatedAt = new Date().toISOString();
                found = row;
            }
        });
        writeRaw(rows);
        return found ? clone(found) : null;
    }

    function update(id, changes) {
        if (!id || !changes || typeof changes !== 'object') return null;
        var rows = list();
        var found = null;
        rows.forEach(function (row, index) {
            if (row.id !== id) return;
            found = normalize(Object.assign({}, row, changes, {
                id: row.id,
                updatedAt: new Date().toISOString()
            }));
            rows[index] = found;
        });
        if (!found) return null;
        writeRaw(rows);
        return clone(found);
    }

    function inboxHref() {
        var path = ((root.location && root.location.pathname) || '').replace(/\\/g, '/').toLowerCase();
        if (path.indexOf('/it_kreezby/') >= 0) return 'index.html';
        var parts = path.split('/').filter(Boolean);
        if (parts.length && /\.html?$/i.test(parts[parts.length - 1])) parts.pop();
        var depth = 0;
        var roots = ['admin', 'staff', 'admin_names', 'staff_names', 'retailer', 'customer', 'auth'];
        for (var i = parts.length - 1; i >= 0; i--) {
            if (roots.indexOf(parts[i]) >= 0) {
                depth = parts.length - i - 1;
                break;
            }
        }
        var prefix = '';
        for (var d = 0; d <= depth; d++) prefix += '../';
        return prefix + 'it_kreezby/index.html';
    }

    root.KreezbyIssueReports = {
        STORAGE_KEY: STORAGE_KEY,
        add: add,
        list: list,
        currentReporter: currentReporter,
        setStatus: setStatus,
        update: update,
        prepareAttachment: prepareAttachment,
        formatReceived: formatReceived,
        inboxHref: inboxHref,
        securityIncidentTypes: SECURITY_INCIDENT_TYPES.slice(),
        ensureCyberExerciseReports: ensureCyberExerciseReports,
        removeLegacyTrainingReports: removeLegacyTrainingReports
    };

    var legacyCleanupError = null;
    try {
        removeLegacyTrainingReports();
    } catch (error) {
        legacyCleanupError = error;
    }
    root.KreezbyIssueReports.legacyCleanupError = legacyCleanupError;

    // Report an Issue forms: a "Remove" button next to the chosen file, so a wrong file can be
    // taken off before submitting. Shows only while a file is chosen.
    function addRemoveButton(input) {
        if (!input || input.getAttribute('data-kz-remove') === '1') return;
        input.setAttribute('data-kz-remove', '1');
        if (!document.getElementById('kz-file-remove-style')) {
            var style = document.createElement('style');
            style.id = 'kz-file-remove-style';
            style.textContent = '.kz-file-remove{display:inline-flex;align-items:center;gap:6px;margin-top:8px;padding:6px 14px;border:1px solid #e0b4b4;border-radius:999px;background:#fff5f5;color:#c62828;font:inherit;font-size:13px;font-weight:700;cursor:pointer;}'
                + '.kz-file-remove:hover{background:#ffebee;border-color:#c62828;}'
                + '.kz-file-remove[hidden]{display:none;}';
            document.head.appendChild(style);
        }
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'kz-file-remove';
        btn.textContent = '✕ Remove file';
        btn.hidden = true;
        btn.setAttribute('aria-label', 'Remove the chosen file');
        input.insertAdjacentElement('afterend', btn);
        function sync() {
            var has = !!(input.files && input.files.length);
            btn.hidden = !has;
            if (has) btn.textContent = '✕ Remove ' + (input.files.length > 1 ? input.files.length + ' files' : input.files[0].name);
        }
        input.addEventListener('change', sync);
        btn.addEventListener('click', function () {
            input.value = '';
            sync();
            input.focus();
        });
        var form = input.form;
        if (form) form.addEventListener('reset', function () { setTimeout(sync, 0); });
        sync();
    }

    function wireFileRemoval() {
        var inputs = document.querySelectorAll('form.report-form input[type="file"], input[type="file"][name="attachment"]');
        Array.prototype.forEach.call(inputs, addRemoveButton);
    }

    function wireCyberIncidentOptions() {
        document.querySelectorAll('form select[name="issueType"]').forEach(function (select) {
            if (select.getAttribute('data-kz-cyber-wired') === '1') return;
            select.setAttribute('data-kz-cyber-wired', '1');
            var group = document.createElement('optgroup');
            group.label = 'Cybersecurity incidents';
            group.setAttribute('data-kz-cyber-types', '1');
            SECURITY_INCIDENT_TYPES.forEach(function (type) {
                var exists = Array.prototype.some.call(select.options, function (option) {
                    return option.value === type;
                });
                if (exists) return;
                var option = document.createElement('option');
                option.value = type;
                option.textContent = type;
                group.appendChild(option);
            });
            if (group.children.length) select.appendChild(group);
            var guidance = document.createElement('small');
            guidance.className = 'kz-cyber-report-guidance';
            guidance.textContent = 'Only report incidents you actually observed. Do not include passwords, attack payloads, or sensitive personal data.';
            guidance.style.cssText = 'display:block;margin-top:6px;color:#667085;font-size:12px;line-height:1.45;';
            select.insertAdjacentElement('afterend', guidance);
        });
    }

    function enhanceReportForms() {
        wireFileRemoval();
        wireCyberIncidentOptions();
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', enhanceReportForms);
    else enhanceReportForms();
    document.addEventListener('turbo:frame-load', enhanceReportForms);
    document.addEventListener('kreezby:page-load', enhanceReportForms);
})(window);
