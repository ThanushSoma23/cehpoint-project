const USERNAME_PATTERN = /^[a-zA-Z0-9._-]{3,64}$/
const EMAIL_PATTERN = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/

export function validateLoginIdentifier(rawValue: string): string | null {
  const cleaned = rawValue.trim().toLowerCase()
  if (cleaned.includes('@')) {
    if (cleaned.length < 5 || cleaned.length > 254 || !EMAIL_PATTERN.test(cleaned)) {
      return 'Enter a valid email address or analyst username.'
    }
    return null
  }
  if (!USERNAME_PATTERN.test(cleaned)) {
    return 'Enter a valid email address or username (3–64 characters: letters, digits, ".", "_", or "-").'
  }
  return null
}

export function validateRegistrationPassword(password: string): string | null {
  if (!password || password.length < 12 || !password.trim()) {
    return 'Password must be at least 12 characters.'
  }
  if (password.length > 128) {
    return 'Password must not exceed 128 characters.'
  }
  if (!/[A-Z]/.test(password)) {
    return 'Password must include at least one uppercase letter.'
  }
  if (!/[a-z]/.test(password)) {
    return 'Password must include at least one lowercase letter.'
  }
  if (!/[0-9]/.test(password)) {
    return 'Password must include at least one digit.'
  }
  if (!/[^A-Za-z0-9\s]/.test(password)) {
    return 'Password must include at least one special character.'
  }
  return null
}

export function validateRegistrationForm(input: {
  fullName: string
  email: string
  password: string
  confirmPassword: string
}): string | null {
  const cleanName = input.fullName.replace(/\s+/g, ' ').trim()
  if (cleanName.length < 2 || cleanName.length > 128) {
    return 'Full name must be between 2 and 128 characters.'
  }
  const cleanEmail = input.email.trim().toLowerCase()
  if (cleanEmail.length < 5 || cleanEmail.length > 254 || !EMAIL_PATTERN.test(cleanEmail)) {
    return 'Enter a valid email address.'
  }
  const pwError = validateRegistrationPassword(input.password)
  if (pwError) {
    return pwError
  }
  if (input.password !== input.confirmPassword) {
    return 'Passwords do not match.'
  }
  return null
}
