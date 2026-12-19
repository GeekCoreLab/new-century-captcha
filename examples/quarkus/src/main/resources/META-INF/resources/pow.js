// 在 Web Worker 中计算，页面始终可以响应用户操作。
self.onmessage = async ({data: {id, difficulty, metadata, expiresAt}}) => {
  const encoder = new TextEncoder()
  const proofs = []
  let tries = 0
  try {
    for (let i = 0; i < (metadata.count || 1); i++) {
      const prefix = metadata.count ? id + ':' + i + ':' : id + ':'
      for (let n = 0; ; n++) {
        if (++tries % 512 === 0) {
          if (Date.now() >= expiresAt * 1000) throw Error('计算超时，请降低难度或延长有效期。')
          postMessage({done:i, tries})
        }
        const digest = await crypto.subtle.digest('SHA-256', encoder.encode(prefix + n))
        if (Math.clz32(new DataView(digest).getUint32(0)) >= difficulty) {
          proofs.push(n)
          postMessage({done:i+1, tries})
          break
        }
      }
    }
    postMessage({done:proofs.length, tries, proof:proofs.join(',')})
  } catch (error) {
    postMessage({error:error.message})
  }
}
