import { createApp } from 'vue'
import App from './App.vue'
import './styles.css'
import { loadConfig, startPolling } from './api'

createApp(App).mount('#app')
loadConfig().then(startPolling)
