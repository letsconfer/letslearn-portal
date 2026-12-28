import { initializeApp, getApps, getApp } from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js';
import {
  getAuth,
  signInWithEmailAndPassword,
  signOut,
  onAuthStateChanged,
  setPersistence,
  browserLocalPersistence
} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js';

export const WORKER_ORIGIN = 'https://llh-auth-gate.learnaiwithvs.workers.dev';
export const WORKER_HOME_URL = `${WORKER_ORIGIN}/api/app/home`;
export const WORKER_SESSION_URL = `${WORKER_ORIGIN}/api/session`;
export const WORKER_LOGOUT_URL = `${WORKER_ORIGIN}/api/session/logout`;
export const SHELL_HOME_PATH = '/main/index.html';

const firebaseConfig = {
  apiKey: 'AIzaSyAUfovOpM6R51Ij_xNJFSKhcuDbTlh88bI',
  authDomain: 'explorenewtongues.firebaseapp.com',
  projectId: 'explorenewtongues',
  storageBucket: 'explorenewtongues.firebasestorage.app',
  messagingSenderId: '470313903400',
  appId: '1:470313903400:web:b608497f10de02355ddc1d'
};

export const firebaseApp = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const auth = getAuth(firebaseApp);

let persistenceReady = null;

export async function ensureAuthPersistence() {
  if (!persistenceReady) {
    persistenceReady = setPersistence(auth, browserLocalPersistence).catch((err) => {
      console.warn('Auth persistence fallback:', err);
    });
  }
  return persistenceReady;
}

export async function establishWorkerSession(idToken) {
  const response = await fetch(WORKER_SESSION_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ idToken })
  });

  if (!response.ok) {
    const details = await response.text().catch(() => '');
    throw new Error(`Session verification failed (${response.status})${details ? `: ${details}` : ''}`);
  }

  return response;
}

export async function signInWithCredentials(email, password) {
  await ensureAuthPersistence();
  const credential = await signInWithEmailAndPassword(auth, email.trim(), password);
  const idToken = await credential.user.getIdToken(true);
  await establishWorkerSession(idToken);
  return { user: credential.user, idToken, redirectTo: SHELL_HOME_PATH };
}

export async function getCurrentIdToken(forceRefresh = false) {
  const user = auth.currentUser;
  if (!user) return null;
  return user.getIdToken(forceRefresh);
}

export function notifyHostAuthSuccess(redirectTo = SHELL_HOME_PATH) {
  if (window.parent && window.parent !== window) {
    window.parent.postMessage(
      { type: 'AUTH_SUCCESS', redirectTo },
      window.location.origin
    );
  }
}

export function watchAuthState(callback) {
  return onAuthStateChanged(auth, callback);
}

export async function signOutUser() {
  await fetch(WORKER_LOGOUT_URL, {
    method: 'POST',
    credentials: 'include'
  }).catch(() => {});
  await signOut(auth);
}
import { initializeApp, getApps, getApp } from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js';
import {
  getAuth,
  signInWithEmailAndPassword,
  signOut,
  onAuthStateChanged,
  setPersistence,
  browserLocalPersistence
} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js';

export const WORKER_ORIGIN = 'https://llh-auth-gate.learnaiwithvs.workers.dev';
export const WORKER_HOME_URL = `${WORKER_ORIGIN}/api/app/home`;
export const WORKER_SESSION_URL = `${WORKER_ORIGIN}/api/session`;
export const WORKER_LOGOUT_URL = `${WORKER_ORIGIN}/api/session/logout`;
export const SHELL_HOME_PATH = '/main/index.html';

const firebaseConfig = {
  apiKey: 'AIzaSyAUfovOpM6R51Ij_xNJFSKhcuDbTlh88bI',
  authDomain: 'explorenewtongues.firebaseapp.com',
  projectId: 'explorenewtongues',
  storageBucket: 'explorenewtongues.firebasestorage.app',
  messagingSenderId: '470313903400',
  appId: '1:470313903400:web:b608497f10de02355ddc1d'
};

export const firebaseApp = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const auth = getAuth(firebaseApp);

let persistenceReady = null;

export async function ensureAuthPersistence() {
  if (!persistenceReady) {
    persistenceReady = setPersistence(auth, browserLocalPersistence).catch((err) => {
      console.warn('Auth persistence fallback:', err);
    });
  }
  return persistenceReady;
}

export async function establishWorkerSession(idToken) {
  const response = await fetch(WORKER_SESSION_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ idToken })
  });

  if (!response.ok) {
    const details = await response.text().catch(() => '');
    throw new Error(`Session verification failed (${response.status})${details ? `: ${details}` : ''}`);
  }

  return response;
}

export async function signInWithCredentials(email, password) {
  await ensureAuthPersistence();
  const credential = await signInWithEmailAndPassword(auth, email.trim(), password);
  const idToken = await credential.user.getIdToken(true);
  await establishWorkerSession(idToken);
  return { user: credential.user, idToken, redirectTo: SHELL_HOME_PATH };
}

export async function getCurrentIdToken(forceRefresh = false) {
  const user = auth.currentUser;
  if (!user) return null;
  return user.getIdToken(forceRefresh);
}

export function notifyHostAuthSuccess(redirectTo = SHELL_HOME_PATH) {
  if (window.parent && window.parent !== window) {
    window.parent.postMessage(
      { type: 'AUTH_SUCCESS', redirectTo },
      window.location.origin
    );
  }
}

export function watchAuthState(callback) {
  return onAuthStateChanged(auth, callback);
}

export async function signOutUser() {
  await fetch(WORKER_LOGOUT_URL, {
    method: 'POST',
    credentials: 'include'
  }).catch(() => {});
  await signOut(auth);
}
import { initializeApp, getApps, getApp } from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js';
import {
  getAuth,
  signInWithEmailAndPassword,
  signOut,
  onAuthStateChanged,
  setPersistence,
  browserLocalPersistence
} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js';

export const WORKER_ORIGIN = 'https://llh-auth-gate.learnaiwithvs.workers.dev';
export const WORKER_HOME_URL = `${WORKER_ORIGIN}/api/app/home`;
export const WORKER_SESSION_URL = `${WORKER_ORIGIN}/api/session`;
export const WORKER_LOGOUT_URL = `${WORKER_ORIGIN}/api/session/logout`;
export const SHELL_HOME_PATH = '/main/index.html';

const firebaseConfig = {
  apiKey: 'AIzaSyAUfovOpM6R51Ij_xNJFSKhcuDbTlh88bI',
  authDomain: 'explorenewtongues.firebaseapp.com',
  projectId: 'explorenewtongues',
  storageBucket: 'explorenewtongues.firebasestorage.app',
  messagingSenderId: '470313903400',
  appId: '1:470313903400:web:b608497f10de02355ddc1d'
};

export const firebaseApp = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const auth = getAuth(firebaseApp);

let persistenceReady = null;

export async function ensureAuthPersistence() {
  if (!persistenceReady) {
    persistenceReady = setPersistence(auth, browserLocalPersistence).catch((err) => {
      console.warn('Auth persistence fallback:', err);
    });
  }
  return persistenceReady;
}

export async function establishWorkerSession(idToken) {
  const response = await fetch(WORKER_SESSION_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ idToken })
  });

  if (!response.ok) {
    const details = await response.text().catch(() => '');
    throw new Error(`Session verification failed (${response.status})${details ? `: ${details}` : ''}`);
  }

  return response;
}

export async function signInWithCredentials(email, password) {
  await ensureAuthPersistence();
  const credential = await signInWithEmailAndPassword(auth, email.trim(), password);
  const idToken = await credential.user.getIdToken(true);
  await establishWorkerSession(idToken);
  return { user: credential.user, idToken, redirectTo: SHELL_HOME_PATH };
}

export async function getCurrentIdToken(forceRefresh = false) {
  const user = auth.currentUser;
  if (!user) return null;
  return user.getIdToken(forceRefresh);
}

export function notifyHostAuthSuccess(redirectTo = SHELL_HOME_PATH) {
  if (window.parent && window.parent !== window) {
    window.parent.postMessage(
      { type: 'AUTH_SUCCESS', redirectTo },
      window.location.origin
    );
  }
}

export function watchAuthState(callback) {
  return onAuthStateChanged(auth, callback);
}

export async function signOutUser() {
  await fetch(WORKER_LOGOUT_URL, {
    method: 'POST',
    credentials: 'include'
  }).catch(() => {});
  await signOut(auth);
}
