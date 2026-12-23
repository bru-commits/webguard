// Reference data for the local analysis engine.
// Kept deliberately small and conservative: well-known consumer, tech and financial services.

// `label` is the second-level label used for lookalike comparisons.
// `domains` lists the registrable domains that legitimately belong to the brand.
export const BRANDS = [
  { name: 'Google', label: 'google', domains: ['google.com', 'google.nl', 'google.co.uk', 'gstatic.com', 'googleapis.com', 'googleusercontent.com'] },
  { name: 'Gmail', label: 'gmail', domains: ['gmail.com'] },
  { name: 'YouTube', label: 'youtube', domains: ['youtube.com', 'youtu.be'] },
  { name: 'Microsoft', label: 'microsoft', domains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com', 'xbox.com', 'bing.com', 'azure.com'] },
  { name: 'Apple', label: 'apple', domains: ['apple.com', 'icloud.com'] },
  { name: 'PayPal', label: 'paypal', domains: ['paypal.com', 'paypal.me'] },
  { name: 'Amazon', label: 'amazon', domains: ['amazon.com', 'amazon.co.uk', 'amazon.nl', 'amazon.de', 'amazon.fr', 'amazonaws.com'] },
  { name: 'Facebook', label: 'facebook', domains: ['facebook.com', 'fb.com', 'fb.me'] },
  { name: 'Instagram', label: 'instagram', domains: ['instagram.com'] },
  { name: 'WhatsApp', label: 'whatsapp', domains: ['whatsapp.com', 'whatsapp.net'] },
  { name: 'Netflix', label: 'netflix', domains: ['netflix.com'] },
  { name: 'Discord', label: 'discord', domains: ['discord.com', 'discord.gg', 'discordapp.com'] },
  { name: 'Steam', label: 'steam', domains: ['steampowered.com', 'steamcommunity.com', 'steamstatic.com'] },
  { name: 'GitHub', label: 'github', domains: ['github.com', 'githubusercontent.com'] },
  { name: 'LinkedIn', label: 'linkedin', domains: ['linkedin.com'] },
  { name: 'Dropbox', label: 'dropbox', domains: ['dropbox.com'] },
  { name: 'Twitter/X', label: 'twitter', domains: ['twitter.com', 'x.com', 't.co'] },
  { name: 'Binance', label: 'binance', domains: ['binance.com'] },
  { name: 'Coinbase', label: 'coinbase', domains: ['coinbase.com'] },
  { name: 'MetaMask', label: 'metamask', domains: ['metamask.io'] },
  { name: 'eBay', label: 'ebay', domains: ['ebay.com', 'ebay.nl', 'ebay.co.uk', 'ebay.de'] },
  { name: 'DHL', label: 'dhl', domains: ['dhl.com', 'dhl.de', 'dhl.nl'] },
  { name: 'FedEx', label: 'fedex', domains: ['fedex.com'] },
  { name: 'PostNL', label: 'postnl', domains: ['postnl.nl'] },
  { name: 'Rabobank', label: 'rabobank', domains: ['rabobank.nl', 'rabobank.com'] },
  { name: 'ABN AMRO', label: 'abnamro', domains: ['abnamro.nl'] },
  { name: 'ING', label: 'ing', domains: ['ing.nl', 'ing.com'] },
  { name: 'Bank of America', label: 'bankofamerica', domains: ['bankofamerica.com'] },
  { name: 'Chase', label: 'chase', domains: ['chase.com'] },
  { name: 'Wells Fargo', label: 'wellsfargo', domains: ['wellsfargo.com'] },
  { name: 'Roblox', label: 'roblox', domains: ['roblox.com'] },
  { name: 'Epic Games', label: 'epicgames', domains: ['epicgames.com', 'unrealengine.com'] },
  { name: 'Spotify', label: 'spotify', domains: ['spotify.com'] },
  { name: 'Yahoo', label: 'yahoo', domains: ['yahoo.com'] },
  { name: 'Telegram', label: 'telegram', domains: ['telegram.org', 't.me'] },
  { name: 'Adobe', label: 'adobe', domains: ['adobe.com'] },
  { name: 'Zoom', label: 'zoom', domains: ['zoom.us', 'zoom.com'] },
  { name: 'DocuSign', label: 'docusign', domains: ['docusign.com', 'docusign.net'] }
];

// Free hosting platforms: a subdomain here belongs to an arbitrary account holder,
// so the account name is not treated as brand ownership.
export const HOSTING_PLATFORMS = [
  'github.io', 'pages.dev', 'netlify.app', 'vercel.app', 'web.app', 'firebaseapp.com',
  'herokuapp.com', 'blogspot.com', 'wixsite.com', 'weebly.com', 'webflow.io', 'notion.site',
  'glitch.me', 'onrender.com', 'azurewebsites.net', 'workers.dev', 'appspot.com',
  'carrd.co', 'wordpress.com', 'replit.dev', 'gitbook.io', 'sites.google.com', '000webhostapp.com'
];

// Multi-label public suffixes (so "shop.example.co.uk" resolves to "example.co.uk").
export const TWO_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'co.nz', 'co.jp',
  'co.in', 'com.br', 'com.mx', 'com.tr', 'com.cn', 'com.sg', 'co.za'
]);

// Top-level domains disproportionately used for throwaway or abusive sites.
// Indicator weight is low: these only matter in combination with other signals.
export const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'country',
  'link', 'rest', 'monster', 'cam', 'loan', 'work', 'quest', 'icu', 'buzz'
]);
