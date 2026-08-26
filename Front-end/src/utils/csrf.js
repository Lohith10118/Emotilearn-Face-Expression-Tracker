import axios from 'axios';

let csrfTokenPromise = null;
let csrfToken = '';

export async function ensureCsrfToken() {
  if (!csrfTokenPromise) {
    csrfTokenPromise = axios
      .get('/csrf-token')
      .then((response) => {
        csrfToken = response.data?.csrfToken || '';
        return csrfToken;
      })
      .catch((error) => {
        csrfTokenPromise = null;
        csrfToken = '';
        throw error;
      });
  }

  return csrfTokenPromise;
}

export function getCsrfToken() {
  return csrfToken;
}

