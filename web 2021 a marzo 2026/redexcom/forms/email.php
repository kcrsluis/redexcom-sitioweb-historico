<?php
declare(strict_types=1);

header('Content-Type: text/plain; charset=UTF-8');

try {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        exit('Método no permitido');
    }

    // Honeypot anti-spam: si este campo viene lleno, es muy probable que sea un bot
    $website = trim($_POST['website'] ?? '');
    if ($website !== '') {
        http_response_code(400);
        exit('Solicitud no válida');
    }

    $name = trim($_POST['name'] ?? '');
    $email = trim($_POST['email'] ?? '');
    $subject = trim($_POST['subject'] ?? '');
    $messageBody = trim($_POST['message'] ?? '');

    if ($name === '' || $email === '' || $subject === '' || $messageBody === '') {
        http_response_code(400);
        exit('Faltan campos obligatorios');
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        http_response_code(400);
        exit('Correo electrónico inválido');
    }

    if (
        mb_strlen($name) > 120 ||
        mb_strlen($email) > 200 ||
        mb_strlen($subject) > 200 ||
        mb_strlen($messageBody) > 5000
    ) {
        http_response_code(400);
        exit('Uno o más campos exceden la longitud permitida');
    }

    // Evitar inyección de encabezados
    $name = str_replace(["\r", "\n"], ' ', $name);
    $email = str_replace(["\r", "\n"], '', $email);
    $subject = str_replace(["\r", "\n"], ' ', $subject);

    $to = 'ventas@redexcom.com';
    $from = 'ventas@redexcom.com';
    $safeSubject = '[Web Redexcom] ' . $subject;

    $message = "Nuevo mensaje enviado desde el sitio web de Redexcom\n\n";
    $message .= "Nombre: {$name}\n";
    $message .= "Correo: {$email}\n";
    $message .= "Asunto: {$subject}\n\n";
    $message .= "Mensaje:\n{$messageBody}\n";

    $headers = [];
    $headers[] = "From: Redexcom Web <{$from}>";
    $headers[] = "Reply-To: {$email}";
    $headers[] = "MIME-Version: 1.0";
    $headers[] = "Content-Type: text/plain; charset=UTF-8";

    $sent = mail($to, $safeSubject, $message, implode("\r\n", $headers));

    if (!$sent) {
        http_response_code(500);
        exit('No se pudo enviar el mensaje. Intente más tarde.');
    }

    echo 'OK';

} catch (Throwable $e) {
    http_response_code(500);
    exit('Error interno al procesar la solicitud');
}