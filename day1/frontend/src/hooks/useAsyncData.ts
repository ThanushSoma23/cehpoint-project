import { useCallback, useEffect, useState } from 'react'

interface AsyncResult<T> {
  key: string
  data: T | null
  error: unknown
}

export function useAsyncData<T>(
  requestKey: string,
  fetcher: (signal: AbortSignal) => Promise<T>,
) {
  const [nonce, setNonce] = useState(0)
  const fullKey = `${requestKey}::${nonce}`

  const [state, setState] = useState<AsyncResult<T>>({
    key: '',
    data: null,
    error: null,
  })

  useEffect(() => {
    const controller = new AbortController()
    let active = true

    fetcher(controller.signal)
      .then((data) => {
        if (active) {
          setState({ key: fullKey, data, error: null })
        }
      })
      .catch((error: unknown) => {
        if (error instanceof DOMException && error.name === 'AbortError') {
          return
        }
        if (active) {
          setState({ key: fullKey, data: null, error })
        }
      })

    return () => {
      active = false
      controller.abort()
    }
  }, [fullKey, fetcher])

  const reload = useCallback(() => {
    setNonce((n) => n + 1)
  }, [])

  const loading = state.key !== fullKey
  return {
    data: loading ? null : state.data,
    error: loading ? null : state.error,
    loading,
    reload,
  }
}
