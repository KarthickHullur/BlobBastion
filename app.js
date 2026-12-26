(() => {
  'use strict';

  // --- Navbar scroll hairline state ---
  const navbar = document.getElementById('navbar');
  const syncNavbar = () => {
    if (navbar) {
      navbar.classList.toggle('is-scrolled', window.scrollY > 4);
    }
  };
  syncNavbar();
  window.addEventListener('scroll', syncNavbar, { passive: true });

  // --- Mobile navigation drawer ---
  const mobileToggle = document.getElementById('mobileMenuToggle');
  const mobileDrawer = document.getElementById('mobileNavDrawer');

  const closeMobileMenu = () => {
    if (!mobileToggle || !mobileDrawer) return;
    mobileToggle.setAttribute('aria-expanded', 'false');
    mobileDrawer.hidden = true;
  };

  if (mobileToggle && mobileDrawer) {
    mobileToggle.addEventListener('click', () => {
      const isOpen = mobileToggle.getAttribute('aria-expanded') === 'true';
      mobileToggle.setAttribute('aria-expanded', String(!isOpen));
      mobileDrawer.hidden = isOpen;
    });

    mobileDrawer.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', closeMobileMenu);
    });
  }

  // --- Modal Management (Request a Demo / Schedule a Briefing / Sign in) ---
  const demoModal = document.getElementById('demoModal');
  const demoModalEyebrow = document.getElementById('demoModalEyebrow');
  const demoModalTitle = document.getElementById('demoModalTitle');
  const demoForm = document.getElementById('demoForm');
  const demoFormError = document.getElementById('demoFormError');
  const demoConfirmation = document.getElementById('demoConfirmation');
  const demoConfirmationText = document.getElementById('demoConfirmationText');

  const signInModal = document.getElementById('signInModal');
  const signInForm = document.getElementById('signInForm');
  const signInFormError = document.getElementById('signInFormError');
  const signInNotice = document.getElementById('signInNotice');

  let lastTrigger = null;

  const closeAllModals = () => {
    [demoModal, signInModal].forEach((modal) => {
      if (modal) modal.hidden = true;
    });
    document.body.classList.remove('modal-open');
    if (lastTrigger && typeof lastTrigger.focus === 'function') {
      lastTrigger.focus();
      lastTrigger = null;
    }
  };

  const openModal = (type, triggerEl) => {
    closeMobileMenu();
    lastTrigger = triggerEl || document.activeElement;

    if (type === 'signin' && signInModal) {
      if (signInForm) signInForm.reset();
      if (signInFormError) signInFormError.hidden = true;
      if (signInNotice) signInNotice.hidden = true;
      signInModal.hidden = false;
      document.body.classList.add('modal-open');
      const emailInput = document.getElementById('ssoEmail');
      if (emailInput) emailInput.focus();
      return;
    }

    if (demoModal) {
      const isBriefing = type === 'briefing';
      if (demoModalEyebrow) {
        demoModalEyebrow.textContent = isBriefing ? 'EXECUTIVE BRIEFING' : 'ENTERPRISE DEMO';
      }
      if (demoModalTitle) {
        demoModalTitle.textContent = isBriefing ? 'Schedule a Briefing' : 'Request a Demo';
      }
      if (demoForm) {
        demoForm.hidden = false;
        demoForm.reset();
      }
      if (demoFormError) demoFormError.hidden = true;
      if (demoConfirmation) demoConfirmation.hidden = true;

      demoModal.hidden = false;
      document.body.classList.add('modal-open');
      const nameInput = document.getElementById('fullName');
      if (nameInput) nameInput.focus();
    }
  };

  document.querySelectorAll('[data-open-modal]').forEach((el) => {
    el.addEventListener('click', (event) => {
      event.preventDefault();
      openModal(el.getAttribute('data-open-modal'), el);
    });
  });

  document.querySelectorAll('[data-close-modal]').forEach((el) => {
    el.addEventListener('click', closeAllModals);
  });

  [demoModal, signInModal].forEach((modal) => {
    if (!modal) return;
    modal.addEventListener('click', (event) => {
      if (event.target === modal) closeAllModals();
    });
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      closeAllModals();
    }
  });

  // Demo / Briefing Form Submission
  if (demoForm) {
    demoForm.addEventListener('submit', (event) => {
      event.preventDefault();
      const name = document.getElementById('fullName').value.trim();
      const email = document.getElementById('workEmail').value.trim();
      const company = document.getElementById('company').value.trim();
      const env = document.getElementById('storageEnv').value;

      if (!name || !email || !company) {
        demoFormError.textContent = 'Please complete your name, work email, and organization.';
        demoFormError.hidden = false;
        return;
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        demoFormError.textContent = 'Please enter a valid work email address.';
        demoFormError.hidden = false;
        return;
      }

      demoFormError.hidden = true;
      demoForm.hidden = true;
      demoConfirmationText.textContent =
        `Thank you, ${name}. We have noted your interest for ${company} (${env}) and will follow up at ${email}.`;
      demoConfirmation.hidden = false;
    });
  }

  // Sign-In Form Submission
  if (signInForm) {
    signInForm.addEventListener('submit', (event) => {
      event.preventDefault();
      const email = document.getElementById('ssoEmail').value.trim();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        signInFormError.textContent = 'Please enter a valid corporate email address.';
        signInFormError.hidden = false;
        return;
      }
      signInFormError.hidden = true;
      if (signInNotice) signInNotice.hidden = false;
    });
  }
})();
