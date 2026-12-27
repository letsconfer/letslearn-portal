import { initializeApp, getApps, getApp } from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js';
import {
  getAuth,
  signInWithEmailAndPassword,
  signOut,
  onAuthStateChanged,
  setPersistence,
  browserLocalPersistence
} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js';

// Public Firebase Web App configuration (safe for client-side auth; real gating happens in Cloudflare Worker)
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
    persistenceReady = setPersistence(auth, browserLocalPersistence).catch(() => {});
  }
  return persistenceReady;
}

export async function signInWithCredentials(email, password) {
  await ensureAuthPersistence();
  const credential = await signInWithEmailAndPassword(auth, email.trim(), password);
  const idToken = await credential.user.getIdToken(true);
  return { user: credential.user, idToken };
}

export async function getCurrentIdToken(forceRefresh = false) {
  const user = auth.currentUser;
  if (!user) return null;
  return user.getIdToken(forceRefresh);
}

export function notifyHostAuthSuccess(redirectTo = '/api/app/home') {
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
  await signOut(auth);
}
