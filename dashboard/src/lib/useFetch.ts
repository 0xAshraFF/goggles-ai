import { useCallback, useEffect, useState } from 'react'
import { errorMessage } from './format'

interface FetchState<T> {
  data: T | null
  error: string | null
  loading: boolean
}

/** Load data on mount and on `reload()`. Pass a stable function. */
export function useFetch<T>(fn: () => Promise<T>) {
  const [state, setState] = useState<FetchState<T>>({ data: null, error: null, loading: true })
  const [nonce, setNonce] = useState(0)

  useEffect(() => {
    let live = true
    fn()
      .then(data => {
        if (live) setState({ data, error: null, loading: false })
      })
      .catch((e: unknown) => {
        if (live) setState({ data: null, error: errorMessage(e), loading: false })
      })
    return () => {
      live = false
    }
  }, [fn, nonce])

  const reload = useCallback(() => setNonce(n => n + 1), [])
  return { ...state, reload }
}
