import { createRoot } from 'react-dom/client';
import App from './App.js';
import { readInvitationFragment } from './invitation-link.js';
import './styles.css';

const initialFragment = readInvitationFragment(window.location);
const rootElement = document.getElementById('root');
if (!rootElement) throw new Error('Missing #root element');

createRoot(rootElement).render(<App initialFragment={initialFragment} />);
