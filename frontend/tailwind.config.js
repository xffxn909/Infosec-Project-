/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        accent: '#205c49',
        pine: {
          50: '#eff6f1', 100: '#e0eee6', 200: '#bcdbcd', 300: '#85b7a4',
          400: '#46836c', 500: '#22634e', 600: '#19553f', 700: '#123e30', 800: '#0f3327',
        },
        gray: {
          50: '#f7f7f2', 100: '#edeee7', 200: '#dfe2d9', 300: '#c8cec4',
          400: '#69736c', 500: '#606a63', 600: '#505c53', 700: '#39483f',
          800: '#233a30', 900: '#172f26',
        },
      },
    },
  },
  plugins: [],
}
