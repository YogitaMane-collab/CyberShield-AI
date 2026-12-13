const APP_NAME = "CyberShield";
const APP_NAME_ACCENT = "AI";

// Set ready: true when we build that page
const PAGES = [
    { id: "dashboard",     label: "Dashboard",          href: "/dashboard.html",     icon: "▦",  ready: true  },
    { id: "url-scanner",   label: "URL Scanner",        href: "/url-scanner.html",   icon: "🔗", ready: true  },
    { id: "email-scanner", label: "Email Scanner",      href: "/email-scanner.html", icon: "✉️", ready: true  },
    { id: "history",       label: "Scan History",       href: "/history.html",       icon: "🕘", ready: true  },
    { id: "analytics",     label: "Security Analytics", href: "/analytics.html",     icon: "📊", ready: true  },
    { id: "threats",       label: "Threat Alerts",      href: "/threats.html",       icon: "⚠️", ready: true  },
    { id: "knowledge",     label: "Knowledge Center",   href: "/knowledge.html",     icon: "📚", ready: true  },
    { id: "profile",       label: "Profile",            href: "/profile.html",       icon: "👤", ready: true  },
    { id: "settings",      label: "Settings",           href: "/settings.html",      icon: "⚙️", ready: true  },
    { id: "qr-scanner",    label: "QR Scanner",         href: "/qr-scanner.html",   icon: "🔳",ready: true },
];

function applyTheme(theme) {    
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("theme", theme); } catch (e) { /* ignore */ }
}

function toggleTheme() {
    const current = document.documentElement.dataset.theme;
    applyTheme(current === "light" ? "dark" : "light");
    updateThemeButton();
}

function updateThemeButton() {
    const button = document.getElementById("themeBtn");
    if (button) {
        button.textContent =
            document.documentElement.dataset.theme === "light" ? "🌙 Dark" : "☀️ Light";
    }
}

function buildSidebar(currentPage) {
    const sidebar = document.getElementById("sidebar");
    if (!sidebar) return;

    const logo = document.createElement("div");
    logo.className = "logo";
    logo.textContent = "🛡️ " + APP_NAME + " ";
    const accent = document.createElement("span");
    accent.textContent = APP_NAME_ACCENT;
    logo.appendChild(accent);
    sidebar.appendChild(logo);

    const nav = document.createElement("nav");

    PAGES.forEach(function (page) {
        const link = document.createElement("a");
        link.className = "nav-link";
        link.textContent = page.icon + "  " + page.label;

        if (page.id === currentPage) link.classList.add("active");

        if (page.ready) {
            link.href = page.href;
        } else {
            link.classList.add("disabled");
            link.setAttribute("aria-disabled", "true");
            const badge = document.createElement("span");
            badge.className = "badge";
            badge.textContent = "Soon";
            link.appendChild(badge);
        }

        nav.appendChild(link);
    });

    sidebar.appendChild(nav);
}

function buildTopbar(title) {
    const topbar = document.getElementById("topbar");
    if (!topbar) return;

    const menuBtn = document.createElement("button");
    menuBtn.className = "btn btn-ghost menu-btn";
    menuBtn.textContent = "☰";
    menuBtn.setAttribute("aria-label", "Open menu");
    menuBtn.addEventListener("click", function () {
        document.body.classList.toggle("menu-open");
    });

    const heading = document.createElement("div");
    heading.className = "topbar-title";
    heading.textContent = title;

    const userName = document.createElement("span");
    userName.className = "user-name";
    userName.id = "userName";

    const themeBtn = document.createElement("button");
    themeBtn.className = "btn btn-ghost";
    themeBtn.id = "themeBtn";
    themeBtn.addEventListener("click", toggleTheme);

    const logoutBtn = document.createElement("button");
    logoutBtn.className = "btn";
    logoutBtn.textContent = "Logout";
    logoutBtn.addEventListener("click", logout);

    topbar.append(menuBtn, heading, userName, themeBtn, logoutBtn);
    updateThemeButton();
}

async function checkLogin() {
    try {
        const response = await fetch("/api/me");
        if (!response.ok) {
            window.location.href = "/login";
            return null;
        }
        const data = await response.json();
        const userName = document.getElementById("userName");
        if (userName && data.user) {
            userName.textContent = data.user.full_name;
        }
        return data.user;
    } catch (error) {
        window.location.href = "/login";
        return null;
    }
}

async function logout() {
    try {
        await fetch("/api/logout", { method: "POST" });
    } finally {
        window.location.href = "/login";
    }
}

document.addEventListener("DOMContentLoaded", function () {
    const currentPage = document.body.dataset.page;
    const title = document.body.dataset.title || "";

    buildSidebar(currentPage);
    buildTopbar(title);
    checkLogin();

    const overlay = document.getElementById("overlay");
    if (overlay) {
        overlay.addEventListener("click", function () {
            document.body.classList.remove("menu-open");
        });
    }
});