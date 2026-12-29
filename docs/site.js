// Responsive popover navbar controller
const header = document.querySelector(".site-header");
const inner = header?.querySelector(".header-inner");
const menu = document.getElementById("site-menu");
const menuButton = header?.querySelector(".menu-button");
const hasNativePopover = Object.hasOwn(HTMLElement.prototype, "popover");

let lastCollapsedWidth = 0;
let measureFrame = 0;

function isMenuOpen() {
  if (!menu) return false;
  return hasNativePopover
    ? menu.matches(":popover-open")
    : menu.classList.contains(":popover-open");
}

function closeMenu() {
  if (!menu) return;
  if (hasNativePopover) {
    if (menu.matches(":popover-open")) menu.hidePopover();
  } else {
    menu.classList.remove(":popover-open");
    menuButton?.setAttribute("aria-expanded", "false");
  }
}

function syncNavLayout() {
  if (!header || !inner || !menu) return;

  const wasWide = header.classList.contains("is-wide");
  const headerWidth = header.getBoundingClientRect().width;
  if (!wasWide && lastCollapsedWidth > 0 && headerWidth <= lastCollapsedWidth) {
    return;
  }

  const wasOpen = !wasWide && isMenuOpen();
  header.classList.add("is-measuring", "is-wide");
  menu.removeAttribute("popover");

  const fitsInline = inner.scrollWidth <= inner.clientWidth;

  if (fitsInline) {
    header.classList.add("is-wide");
    menu.classList.remove(":popover-open");
    lastCollapsedWidth = 0;
  } else {
    header.classList.remove("is-wide");
    menu.setAttribute("popover", "auto");
    lastCollapsedWidth = headerWidth;
    if (wasOpen) {
      if (hasNativePopover) {
        menu.showPopover();
      } else {
        menu.classList.add(":popover-open");
        menuButton?.setAttribute("aria-expanded", "true");
      }
    }
  }

  cancelAnimationFrame(measureFrame);
  measureFrame = requestAnimationFrame(() => {
    header.classList.remove("is-measuring");
  });
}

if (header && inner && menu) {
  const observer = new ResizeObserver(() => syncNavLayout());
  observer.observe(header);
  observer.observe(menu);
  syncNavLayout();

  // Close mobile popover when jumping to an in-page section
  menu.addEventListener("click", (event) => {
    if (!header.classList.contains("is-wide") && event.target.closest('a[href^="#"]')) {
      closeMenu();
    }
  });

  // Minimal fallback when native Popover API is unavailable (zero CDN deps)
  if (!hasNativePopover && menuButton) {
    menuButton.setAttribute("aria-expanded", "false");
    menuButton.addEventListener("click", () => {
      if (header.classList.contains("is-wide")) return;
      const open = menu.classList.toggle(":popover-open");
      menuButton.setAttribute("aria-expanded", String(open));
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && isMenuOpen()) {
        closeMenu();
        menuButton.focus();
      }
    });
    document.addEventListener("click", (event) => {
      if (isMenuOpen() && !menu.contains(event.target) && !menuButton.contains(event.target)) {
        closeMenu();
      }
    });
  }
}

// Copy-to-clipboard buttons (Invoker Commands + single click fallback)
const timers = new WeakMap();
let lastMessage = "";

function report(button, ok) {
  const tip = button.nextElementSibling;
  clearTimeout(timers.get(button));
  button.removeAttribute("data-copied");
  button.removeAttribute("data-failed");

  let message = ok ? "Copied" : "Copy failed";
  if (message === lastMessage) message += "\u00A0";
  lastMessage = message;

  if (tip) tip.textContent = "";
  void button.offsetWidth;
  button.setAttribute(ok ? "data-copied" : "data-failed", "");
  if (tip) requestAnimationFrame(() => (tip.textContent = message));

  timers.set(
    button,
    setTimeout(() => {
      button.removeAttribute("data-copied");
      button.removeAttribute("data-failed");
      if (tip) tip.textContent = "";
    }, 2000)
  );
}

async function copy(button, target) {
  const text = target.matches("input, textarea")
    ? target.value
    : target.innerText.trim();
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    report(button, true);
  } catch {
    report(button, false);
  }
}

if ("CommandEvent" in window) {
  document.addEventListener(
    "command",
    (event) => {
      if (event.command === "--copy") {
        copy(event.source, event.target);
      }
    },
    true
  );
} else {
  document.addEventListener("click", (event) => {
    if (event.defaultPrevented) return;
    const button = event.target.closest('button[command="--copy"]');
    if (!button) return;
    const target = document.getElementById(button.getAttribute("commandfor"));
    if (target) copy(button, target);
  });
}
