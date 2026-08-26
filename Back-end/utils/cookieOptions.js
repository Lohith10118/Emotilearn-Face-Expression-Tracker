function getCookieSameSite() {
  return process.env.NODE_ENV === 'production' ? 'none' : 'lax';
}

function getAuthCookieOptions(maxAge = 24 * 60 * 60 * 1000) {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: getCookieSameSite(),
    maxAge,
  };
}

function getCsrfCookieOptions(maxAge = 24 * 60 * 60 * 1000) {
  return {
    httpOnly: false,
    secure: process.env.NODE_ENV === 'production',
    sameSite: getCookieSameSite(),
    maxAge,
  };
}

function getClearCookieOptions() {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: getCookieSameSite(),
  };
}

module.exports = {
  getAuthCookieOptions,
  getCsrfCookieOptions,
  getClearCookieOptions,
};
