# SageMath base image
FROM sagemath/sagemath:latest

# Become root to install OS deps
USER root

# Install socat (and clean apt cache)
RUN apt-get update \
 && apt-get install -y --no-install-recommends socat \
 && rm -rf /var/lib/apt/lists/*

# Create app dir and give ownership to the 'sage' user
RUN mkdir -p /home/sage/app && chown -R sage:sage /home/sage/app
WORKDIR /home/sage/app

# Drop privileges back to the Sage user
USER sage

# Install Python deps into Sage’s Python environment
# (use --user since we're not root now)
RUN sage -python -m pip install --user --no-cache-dir bitarray

# Flag and code
ARG FLAG="wack{dummy_flag_not_the_real_one_just_for_testing}"
ENV FLAG=${FLAG}

# Copy code owned by sage (Docker 23+ supports --chown)
# If your Docker version doesn't support --chown, keep USER root for this COPY,
# then chown, then USER sage again.
COPY --chown=sage:sage ./RevengeOfTheFrogs/RevengeOfTheFrogs.py ./

EXPOSE 8080

# **Important:** clear Sage’s entrypoint so Docker doesn’t treat CMD as a single arg
ENTRYPOINT []

# Exec-form CMD so each socat address is its own argv
CMD ["socat", "TCP-LISTEN:8080,reuseaddr,fork", "SYSTEM:sage -python RevengeOfTheFrogs.py"]
