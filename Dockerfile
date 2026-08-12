FROM php:8.2-apache

# Расширения PHP, нужные для этого проекта: SQLite (PDO) + загрузка файлов
RUN docker-php-ext-install pdo pdo_sqlite \
    && a2enmod rewrite

# Увеличиваем лимиты на загрузку файлов (в коде MAX_FILE_MB = 200)
RUN { \
    echo "upload_max_filesize = 200M"; \
    echo "post_max_size = 200M"; \
    echo "memory_limit = 256M"; \
    echo "max_execution_time = 300"; \
    } > /usr/local/etc/php/conf.d/uploads.ini

WORKDIR /var/www/html

# Копируем файлы проекта как есть, без изменений
COPY index.html /var/www/html/index.html
COPY api.php /var/www/html/api.php

# Папки для базы данных и загруженных файлов (persist через volume в docker-compose)
RUN mkdir -p /var/www/html/uploads \
    && chown -R www-data:www-data /var/www/html \
    && chmod -R 775 /var/www/html/uploads

EXPOSE 80
