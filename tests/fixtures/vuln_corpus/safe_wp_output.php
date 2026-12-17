<?php
// expect-none
// Owned benign fixture: output escaped for its class.
echo '<p>' . esc_html($_GET['a']) . '</p>';
echo '<input value="' . esc_attr($_POST['b']) . '">';
echo '<a href="' . esc_url($_GET['u']) . '">x</a>';
echo wp_kses_post($_POST['html']);
echo htmlspecialchars($_GET['c'], ENT_QUOTES, 'UTF-8');
echo absint($_GET['n']);
echo sanitize_text_field($_POST['t']);
echo '<script>var x = ' . esc_js($_GET['j']) . ';</script>';
printf('<b>%s</b>', esc_html($_GET['p']));
