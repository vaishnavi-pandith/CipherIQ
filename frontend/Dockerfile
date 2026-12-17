FROM node:22-alpine AS build

WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY . .
# Vite inlines VITE_* at build time; the browser calls the API origin directly (CORS allowlisted).
ARG VITE_API_BASE_URL=http://localhost:8000
ARG VITE_USE_MOCKS=false
ARG VITE_LAB_SCOPE_ID=5c0be000-0000-4000-8000-000000000001
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL VITE_USE_MOCKS=$VITE_USE_MOCKS VITE_LAB_SCOPE_ID=$VITE_LAB_SCOPE_ID
RUN npm run build

FROM nginx:1.27-alpine
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
