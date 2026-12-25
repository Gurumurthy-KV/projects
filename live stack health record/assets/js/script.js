"use strict";

document.addEventListener("DOMContentLoaded", function () {
    const dashboard = document.querySelector(".dashboard");
    const menuToggle = document.querySelector(".menu-toggle");
    if (dashboard && menuToggle) {
        function closeMenu() {
            dashboard.classList.remove("menu-open");
            menuToggle.setAttribute("aria-expanded", "false");
            menuToggle.setAttribute("aria-label", "Open navigation menu");
        }

        menuToggle.addEventListener("click", function () {
            const isOpen = dashboard.classList.toggle("menu-open");
            menuToggle.setAttribute("aria-expanded", String(isOpen));
            menuToggle.setAttribute(
                "aria-label",
                isOpen ? "Close navigation menu" : "Open navigation menu"
            );
        });

        dashboard.querySelectorAll(".sidebar-nav a").forEach(function (link) {
            link.addEventListener("click", closeMenu);
        });

        document.addEventListener("click", function (event) {
            if (!dashboard.contains(event.target)) {
                closeMenu();
            }
        });

        document.addEventListener("keydown", function (event) {
            if (event.key === "Escape") {
                closeMenu();
            }
        });
    }

    document.addEventListener("keydown", function (event) {
        if (event.key === "/" && !event.ctrlKey && !event.metaKey &&
            !event.altKey && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
            const search = document.querySelector(".top-search input");
            if (search) {
                event.preventDefault();
                search.focus();
            }
        }
    });

    document.querySelectorAll("[data-password-toggle]").forEach(function (button) {
        button.addEventListener("click", function () {
            const input = document.getElementById(button.dataset.passwordToggle);
            if (!input) {
                return;
            }
            const showing = input.type === "password";
            input.type = showing ? "text" : "password";
            button.textContent = showing ? "Hide" : "Show";
            button.setAttribute("aria-pressed", String(showing));
            button.setAttribute("aria-label", showing ? "Hide password" : "Show password");
        });
    });

    document.querySelectorAll("[data-password-confirm]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            const password = form.querySelector('[name="password"]');
            const confirmation = form.querySelector('[name="confirm_password"]');
            if (password && confirmation && password.value !== confirmation.value) {
                confirmation.setCustomValidity("The passwords do not match.");
                confirmation.reportValidity();
                event.preventDefault();
                return;
            }
            if (confirmation) {
                confirmation.setCustomValidity("");
            }
        });
        const confirmation = form.querySelector('[name="confirm_password"]');
        if (confirmation) {
            confirmation.addEventListener("input", function () {
                confirmation.setCustomValidity("");
            });
        }
    });

    document.querySelectorAll("[data-contact-form]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            const subject = form.querySelector('[name="subject"]');
            const message = form.querySelector('[name="message"]');
            const invalidField = [subject, message].find(function (field) {
                return field && !field.value.trim();
            });
            if (invalidField) {
                invalidField.setCustomValidity("Please enter a non-empty value.");
                invalidField.reportValidity();
                event.preventDefault();
                return;
            }
        });
        form.querySelectorAll('[name="subject"], [name="message"]').forEach(function (field) {
            field.addEventListener("input", function () {
                field.setCustomValidity("");
            });
        });
    });

    document.querySelectorAll("[data-strength-password]").forEach(function (input) {
        const label = document.querySelector("[data-strength-label]");
        const meter = document.querySelector("[data-strength-meter]");
        if (!label || !meter) return;
        input.addEventListener("input", function () {
            const value = input.value;
            const score = [
                value.length >= 8,
                /[A-Z]/.test(value) && /[a-z]/.test(value),
                /\d/.test(value),
                /[^A-Za-z0-9]/.test(value)
            ].filter(Boolean).length;
            const levels = ["Not entered", "Weak", "Fair", "Good", "Strong"];
            label.textContent = levels[value ? score : 0];
            meter.dataset.strength = value ? String(score) : "0";
        });
    });

    document.querySelectorAll("form[data-loading]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            if (event.defaultPrevented) return;
            const button = form.querySelector('[type="submit"]');
            if (!button || button.disabled) return;
            button.dataset.originalText = button.textContent;
            button.textContent = button.dataset.loadingText || "Please wait…";
            button.disabled = true;
            button.classList.add("is-loading");
        });
    });

    document.querySelectorAll("[data-vaccination-form]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            const vaccinationDate = form.querySelector('[name="vaccination_date"]');
            const nextDate = form.querySelector('[name="next_date"]');
            if (vaccinationDate && nextDate && vaccinationDate.value &&
                nextDate.value && nextDate.value < vaccinationDate.value) {
                nextDate.setCustomValidity("The next vaccination date cannot be before the vaccination date.");
                nextDate.reportValidity();
                event.preventDefault();
                return;
            }
            if (nextDate) {
                nextDate.setCustomValidity("");
            }
        });
    });

    const confirmModal = document.getElementById("confirm-modal");
    const confirmAction = document.getElementById("confirm-modal-action");
    const confirmTitle = document.getElementById("confirm-modal-title");
    const confirmMessage = document.getElementById("confirm-modal-message");
    let pendingConfirmation = null;
    let confirmationTrigger = null;

    function closeConfirmModal() {
        if (!confirmModal) return;
        confirmModal.hidden = true;
        document.body.classList.remove("modal-open");
        pendingConfirmation = null;
        if (confirmationTrigger) {
            confirmationTrigger.focus();
            confirmationTrigger = null;
        }
    }

    function openConfirmModal(title, message, actionLabel, form) {
        if (!confirmModal) return;
        confirmTitle.textContent = title;
        confirmMessage.textContent = message;
        confirmAction.textContent = actionLabel;
        confirmationTrigger = document.activeElement;
        pendingConfirmation = form;
        confirmModal.hidden = false;
        document.body.classList.add("modal-open");
        confirmAction.focus();
    }

    document.querySelectorAll("form[data-logout]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            event.preventDefault();
            openConfirmModal(
                "Are you sure you want to logout?",
                "You are about to sign out of your Livestock Health Tracker account. Do you want to continue?",
                "Yes, Logout",
                form
            );
        });
    });

    document.querySelectorAll("form[data-confirm]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            event.preventDefault();
            openConfirmModal(
                "Confirm this action?",
                form.dataset.confirm || "This action cannot be undone.",
                "Confirm",
                form
            );
        });
    });

    if (confirmModal) {
        confirmModal.querySelectorAll("[data-modal-close]").forEach(function (element) {
            element.addEventListener("click", closeConfirmModal);
        });
        confirmAction.addEventListener("click", function () {
            if (pendingConfirmation) {
                pendingConfirmation.submit();
            }
        });
        document.addEventListener("keydown", function (event) {
            if (event.key === "Escape" && !confirmModal.hidden) {
                closeConfirmModal();
                return;
            }
            if (event.key === "Tab" && !confirmModal.hidden) {
                const focusable = confirmModal.querySelectorAll(
                    'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled])'
                );
                const first = focusable[0];
                const last = focusable[focusable.length - 1];
                if (event.shiftKey && document.activeElement === first) {
                    event.preventDefault();
                    last.focus();
                } else if (!event.shiftKey && document.activeElement === last) {
                    event.preventDefault();
                    first.focus();
                }
            }
        });
    }

    document.querySelectorAll("[data-print]").forEach(function (button) {
        button.addEventListener("click", function () {
            window.print();
        });
    });
});
