import './index.css';
import React from 'react';
import { App } from './App';
import { createRoot } from 'react-dom/client';
import { reloadWhenRestored } from './BackForward';

reloadWhenRestored(window);

const container = document.getElementById('root');
const root = createRoot(container!); 
root.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
