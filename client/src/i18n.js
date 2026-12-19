const translations = {
  tr: {
    appName: 'NAC HUNTER', version: 'v1.2', connected: 'Bağlı', disconnected: 'Bağlantı yok',
    testModules: 'Test modülleri', search: 'Modül ara...', run: 'ÇALIŞTIR', stop: 'DURDUR', noModules: 'Modül bulunamadı',
    layer2: 'Katman 2', recon: 'Keşif', exploit: 'Güvenlik testleri', protocol: 'Protokol', other: 'Diğer',
    low: 'düşük', medium: 'orta', high: 'yüksek', terminalPlaceholder: 'PowerShell komutu yazın...', terminalRun: 'ÇALIŞTIR',
    terminalBanner: 'Komut yazın veya bir modül başlatın', terminalTitle: 'Canlı terminal', terminalReady: 'Hazır',
    terminalClear: 'Ekranı temizle', terminalCopy: 'Görünen çıktıyı kopyala',
    aiTitle: 'AI Asistan', aiEmptyTitle: 'Yeni bir analiz başlat', aiEmpty: 'Bir hedefi, bulguyu veya yapmak istediğin testi yaz.',
    aiPlaceholder: 'Mesaj yaz...', aiSend: 'Gönder', aiNoKeyTitle: 'API anahtarı gerekli',
    aiNoKey: 'AI asistanı kullanmak için ayarlardan seçtiğin sağlayıcının API anahtarını ekle.', aiOpenSettings: 'Ayarları aç',
    aiThinking: 'Düşünüyor...', aiAnalyzing: 'Analiz ediyor · adım {n}', aiRateLimit: 'Sağlayıcı kotası doldu · {n} saniye sonra yeniden denenecek', aiRetryingNoTools: 'Araç desteği olmadan yeniden deneniyor...',
    aiCodeRun: 'Terminalde çalıştır', copied: 'Kopyalandı', copy: 'Kopyala', aiError: 'Hata: {msg}',
    conversationHistory: 'Sohbet geçmişi', newConversation: 'Yeni sohbet', deleteConversation: 'Sohbeti sil',
    deleteConversationConfirm: 'Bu sohbeti ve çıktı dosyalarını kalıcı olarak silmek istiyor musun?',
    historyLoadError: 'Sohbet geçmişi yüklenemedi.', savedLocally: 'Bu bilgisayarda saklanıyor:',
    messagesShort: 'mesaj', keysShort: 'anahtar', viewFullOutput: 'Tam çıktıyı gör', fullOutput: 'Tam araç çıktısı',
    loadMore: 'Devamını yükle', characters: 'karakter', close: 'Kapat', running: 'çalışıyor', finished: 'tamamlandı', denied: 'reddedildi',
    approvalTitle: 'Araç çalıştırma izni', deny: 'Reddet', allowOnce: 'Bir kez izin ver',
    keyInvalid: '{n}. API anahtarı geçersiz. Ayarlardan kontrol et.', inputHint: 'Enter gönderir · Shift+Enter yeni satır',
    settings: 'Ayarlar', apiKey: 'API anahtarı', apiKeys: 'API anahtarları',
    apiKeysHelp: 'En fazla 8 anahtar ekleyebilirsin. Uygulama çalışan anahtarlar arasında sırayla geçer.',
    addKey: 'Anahtar ekle', removeKey: 'Anahtarı kaldır', keyLabel: 'Etiket', noKeys: 'Henüz anahtar eklenmedi.',
    sameOrgLimit: 'Sağlayıcı kotaları geçerlidir. Anahtarlar yalnızca bu tarayıcıda saklanır.',
    aiProvider: 'AI sağlayıcısı', aiProviderHelp: 'OpenRouter varsayılandır; modeli ve erişim anahtarını seç.', ollamaNoKey: 'Yerel Ollama için API anahtarı gerekmez.',
    aiModel: 'AI modeli', language: 'Dil', permissions: 'AI araç izinleri',
    permissionsHelp: 'Bu seçim AI araçları içindir; terminalde senin başlattığın komutları etkilemez.',
    permission_ask: 'Önce sor', permission_ask_help: 'Komut, script ve dış web isteklerinden önce izin ister. Önerilen.',
    permission_allow_all: 'Tümüne izin ver', permission_allow_all_help: 'AI araçları otomatik çalıştırır. Yalnızca güvendiğin test oturumlarında kullan.',
    permission_chat_only: 'Yalnızca sohbet', permission_chat_only_help: 'AI hiçbir komut veya dış araç çalıştırmaz.',
    save: 'Kaydet', cancel: 'İptal', show: 'Göster', hide: 'Gizle',
    activeProcesses: 'Aktif: {n}', modules: 'Modül: {n}',
    toolCommand: 'PowerShell komutu', toolScript: 'Script çalıştırma', toolCVE: 'CVE araması', toolWeb: 'Web sayfası',
    toolHistory: 'Sohbet araması', toolOutput: 'Çıktı okuma', toolMessage: 'Mesaj okuma', you: 'Sen', ai: 'AI'
  },
  en: {
    appName: 'NAC HUNTER', version: 'v1.2', connected: 'Connected', disconnected: 'Disconnected',
    testModules: 'Test modules', search: 'Search modules...', run: 'RUN', stop: 'STOP', noModules: 'No modules found',
    layer2: 'Layer 2', recon: 'Recon', exploit: 'Security tests', protocol: 'Protocol', other: 'Other',
    low: 'low', medium: 'medium', high: 'high', terminalPlaceholder: 'Enter PowerShell command...', terminalRun: 'RUN',
    terminalBanner: 'Enter a command or start a module', terminalTitle: 'Live terminal', terminalReady: 'Ready',
    terminalClear: 'Clear screen', terminalCopy: 'Copy visible output',
    aiTitle: 'AI Assistant', aiEmptyTitle: 'Start a new analysis', aiEmpty: 'Describe a target, finding, or test you want to run.',
    aiPlaceholder: 'Write a message...', aiSend: 'Send', aiNoKeyTitle: 'API key required',
    aiNoKey: 'Add an API key for the selected provider in Settings.', aiOpenSettings: 'Open settings',
    aiThinking: 'Thinking...', aiAnalyzing: 'Analyzing · step {n}', aiRateLimit: 'Provider quota reached · retrying in {n} seconds', aiRetryingNoTools: 'Retrying without tool support...',
    aiCodeRun: 'Run in terminal', copied: 'Copied', copy: 'Copy', aiError: 'Error: {msg}',
    conversationHistory: 'Conversation history', newConversation: 'New conversation', deleteConversation: 'Delete conversation',
    deleteConversationConfirm: 'Permanently delete this conversation and its output files?',
    historyLoadError: 'Could not load conversation history.', savedLocally: 'Stored on this computer:',
    messagesShort: 'messages', keysShort: 'keys', viewFullOutput: 'View full output', fullOutput: 'Full tool output',
    loadMore: 'Load more', characters: 'characters', close: 'Close', running: 'running', finished: 'finished', denied: 'denied',
    approvalTitle: 'Approve tool use', deny: 'Deny', allowOnce: 'Allow once',
    keyInvalid: 'API key {n} is invalid. Check Settings.', inputHint: 'Enter to send · Shift+Enter for a new line',
    settings: 'Settings', apiKey: 'API key', apiKeys: 'API keys',
    apiKeysHelp: 'Add up to 8 keys. The app distributes calls across available keys.',
    addKey: 'Add key', removeKey: 'Remove key', keyLabel: 'Label', noKeys: 'No keys added yet.',
    sameOrgLimit: 'Provider quotas still apply. Keys are stored only in this browser.',
    aiProvider: 'AI provider', aiProviderHelp: 'OpenRouter is the default; choose a model and access key.', ollamaNoKey: 'Local Ollama does not need an API key.',
    aiModel: 'AI model', language: 'Language', permissions: 'AI tool permissions',
    permissionsHelp: 'This controls AI tools; commands you start in the terminal are unaffected.',
    permission_ask: 'Ask first', permission_ask_help: 'Ask before commands, scripts, or external web requests. Recommended.',
    permission_allow_all: 'Allow all', permission_allow_all_help: 'Run AI tools automatically. Use only for trusted test sessions.',
    permission_chat_only: 'Chat only', permission_chat_only_help: 'The AI does not run commands or external tools.',
    save: 'Save', cancel: 'Cancel', show: 'Show', hide: 'Hide',
    activeProcesses: 'Active: {n}', modules: 'Modules: {n}',
    toolCommand: 'PowerShell command', toolScript: 'Run script', toolCVE: 'CVE search', toolWeb: 'Web page',
    toolHistory: 'Conversation search', toolOutput: 'Read output', toolMessage: 'Read message', you: 'You', ai: 'AI'
  }
};

export function getLanguage() {
  return localStorage.getItem('nac_language') || 'tr';
}

export function setLanguage(language) {
  localStorage.setItem('nac_language', language);
}

export function t(key, params = {}) {
  const language = getLanguage();
  let text = translations[language]?.[key] || translations.tr[key] || key;
  for (const [name, value] of Object.entries(params)) text = text.replace(`{${name}}`, value);
  return text;
}

export default translations;
