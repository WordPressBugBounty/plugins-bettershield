/**
 * An add-on's one note near the top of the Overview, when it has one: a
 * title, one sentence and one button to the screen it is about, as the
 * server checked them (`overviewNote` in the page's model). Never a finding,
 * and calm in tone: it is a task, not a warning.
 */

import Alert from '../ui/Alert';
import Button from '../ui/Button';

/**
 * @param {Object} props
 * @param {Object} props.note `{ title, text, action, url }`, or nothing.
 */
export default function AddonNote( { note } ) {
	if ( ! note || ! note.title || ! note.url ) {
		return null;
	}

	return (
		<Alert
			tone="info"
			layout="default"
			title={ note.title }
			desc={ note.text || null }
			actions={
				// A link to another screen, so it is announced as one and can
				// open in a new tab.
				<Button type="primary" size="sm" href={ note.url }>
					{ note.action }
				</Button>
			}
		/>
	);
}
