/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        brand: { 50:'#eef2ff', 500:'#6366f1', 600:'#4f46e5', 700:'#4338ca', 900:'#312e81' },
        threat: { critical:'#dc2626', high:'#ea580c', medium:'#ca8a04', low:'#16a34a' }
      }
    }
  },
  plugins: []
}
